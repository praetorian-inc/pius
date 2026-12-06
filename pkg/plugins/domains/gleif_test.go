package domains

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/praetorian-inc/pius/pkg/client"
	"github.com/praetorian-inc/pius/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newGLEIFPlugin(baseURL string) *GLEIFPlugin {
	return &GLEIFPlugin{client: client.New(), baseURL: baseURL}
}

// ── Mock helpers ──────────────────────────────────────────────────────────────

func gleifRecordResp(r leiRecord) []byte {
	b, _ := json.Marshal(struct {
		Data leiRecord `json:"data"`
	}{Data: r})
	return b
}

func gleifRelationshipResp(parentLEI string) []byte {
	resp := leiRelationshipResponse{
		Data: leiRelationshipData{
			Attributes: leiRelationshipAttributes{
				Relationship: leiRelationshipNodes{
					StartNode: leiNode{ID: "CHILD001", Type: "LEI"},
					EndNode:   leiNode{ID: parentLEI, Type: "LEI"},
				},
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func gleifChildrenResp(currentPage, lastPage int, records ...leiRecord) []byte {
	total := len(records)
	if lastPage > currentPage {
		total = len(records) * lastPage // approximate
	}
	resp := leiChildrenResponse{
		Data: records,
		Meta: leiMeta{Pagination: leiPagination{CurrentPage: currentPage, LastPage: lastPage, Total: total}},
	}
	b, _ := json.Marshal(resp)
	return b
}

func gleifFuzzyResp(lei string) []byte {
	resp := map[string]any{
		"data": []map[string]any{
			{
				"type":       "fuzzycompletions",
				"attributes": map[string]string{"value": "matched"},
				"relationships": map[string]any{
					"lei-records": map[string]any{
						"data": map[string]string{"type": "lei-records", "id": lei},
					},
				},
			},
		},
	}
	b, _ := json.Marshal(resp)
	return b
}

func gleifFuzzyEmpty() []byte {
	b, _ := json.Marshal(map[string]any{"data": []any{}})
	return b
}

func makeLEI(id, name, jurisdiction string, hasParentLink bool) leiRecord {
	links := map[string]string{"reporting-exception": "..."}
	if hasParentLink {
		links = map[string]string{"relationship-record": "https://api.gleif.org/..."}
	}
	return leiRecord{
		ID: id,
		Attributes: leiAttributes{
			Entity: leiEntity{
				LegalName:    leiLegalName{Name: name},
				LegalAddress: leiAddress{Country: jurisdiction},
				Jurisdiction: jurisdiction,
				Status:       "ACTIVE",
			},
		},
		Relationships: leiRelationships{
			DirectParent: leiRelationshipEntry{Links: links},
		},
	}
}

// ── Interface tests ───────────────────────────────────────────────────────────

func TestGLEIFPlugin_Name(t *testing.T) {
	p := newGLEIFPlugin("")
	assert.Equal(t, "gleif", p.Name())
}

func TestGLEIFPlugin_Accepts(t *testing.T) {
	p := newGLEIFPlugin("")
	assert.True(t, p.Accepts(plugins.Input{OrgName: "Acme Corp"}))
	assert.False(t, p.Accepts(plugins.Input{OrgName: ""}))
	assert.False(t, p.Accepts(plugins.Input{Domain: "acme.com"}))
}

func TestGLEIFPlugin_Category_Phase_Mode(t *testing.T) {
	p := newGLEIFPlugin("")
	assert.Equal(t, "domain", p.Category())
	assert.Equal(t, 0, p.Phase())
	assert.Equal(t, plugins.ModePassive, p.Mode())
}

// ── Run() tests ───────────────────────────────────────────────────────────────

func TestGLEIFPlugin_Run_EmptyOrgName(t *testing.T) {
	p := newGLEIFPlugin("http://should-not-be-called")
	findings, err := p.Run(context.Background(), plugins.Input{})
	require.NoError(t, err)
	assert.Empty(t, findings)
}

func TestGLEIFPlugin_Run_NoMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(gleifFuzzyEmpty())
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Unknown Corp"})
	require.NoError(t, err)
	assert.Empty(t, findings)
}

func TestGLEIFPlugin_Run_TopLevelWithSubsidiaries(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", false)
	childA := makeLEI("LEI010", "Acme Subsidiary A", "US", true)
	childB := makeLEI("LEI011", "Acme Subsidiary B", "GB", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case strings.Contains(r.URL.Path, "/direct-children"):
			_, _ = w.Write(gleifChildrenResp(1, 1, childA, childB))
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)

	require.Len(t, findings, 3)
	primaryFinding := findings[0]
	assert.Equal(t, "Acme Corp", primaryFinding.Value)
	assert.NotContains(t, primaryFinding.Data, "corporate_relationship")
	assert.NotContains(t, primaryFinding.Data, "corporate_parent")

	for _, f := range findings[1:] {
		assert.Equal(t, plugins.FindingPreseed, f.Type)
		assert.Equal(t, "gleif", f.Source)
		assert.Equal(t, "organization-name", f.Data["preseed_type"])
		assert.NotContains(t, f.Data, "corporate_relationship")
		assert.Equal(t, plugins.ConfidenceHigh, plugins.TotalConfidence(f))
		require.Len(t, f.Confidences, 2, "resolution and registered relationship are the independent signals")
		assert.False(t, plugins.NeedsReview(f))
	}
	names := []string{findings[1].Value, findings[2].Value}
	assert.Contains(t, names, "Acme Subsidiary A")
	assert.Contains(t, names, "Acme Subsidiary B")
}

func TestGLEIFPlugin_Run_WithDirectParent(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", true)
	parent := makeLEI("LEI_PARENT", "Acme Holdings", "US", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI_PARENT":
			_, _ = w.Write(gleifRecordResp(parent))
		case strings.Contains(r.URL.Path, "/direct-children"):
			_, _ = w.Write(gleifChildrenResp(1, 1))
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)

	require.Len(t, findings, 2)
	assert.NotContains(t, findings[0].Data, "corporate_relationship")
	assert.Equal(t, "Acme Holdings", findings[0].Data["corporate_parent"])
	assert.Equal(t, plugins.FindingPreseed, findings[1].Type)
	assert.Equal(t, "Acme Holdings", findings[1].Value)
	assert.NotContains(t, findings[1].Data, "corporate_relationship")
	assert.Equal(t, "LEI_PARENT", findings[1].Data["lei"])
	assert.NotContains(t, findings[1].Data, "corporate_parent")
}

func TestGLEIFPlugin_Run_WithUltimateParent(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", true)
	directParent := makeLEI("LEI_PARENT", "Acme Holdings", "US", false)
	ultimateParent := makeLEI("LEI_ULTIMATE", "Global Conglomerate Inc", "US", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_ULTIMATE"))
		case r.URL.Path == "/lei-records/LEI_PARENT":
			_, _ = w.Write(gleifRecordResp(directParent))
		case r.URL.Path == "/lei-records/LEI_ULTIMATE":
			_, _ = w.Write(gleifRecordResp(ultimateParent))
		case strings.Contains(r.URL.Path, "/direct-children"):
			_, _ = w.Write(gleifChildrenResp(1, 1))
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)

	require.Len(t, findings, 3)
	assert.Equal(t, "Acme Corp", findings[0].Value)
	assert.Equal(t, "Acme Holdings", findings[1].Value)
	assert.Equal(t, "Global Conglomerate Inc", findings[2].Value)
	assert.Equal(t, "Acme Holdings", findings[0].Data["corporate_parent"])
	for _, finding := range findings {
		assert.NotContains(t, finding.Data, "corporate_relationship")
	}
	assert.NotContains(t, findings[1].Data, "corporate_parent")
	assert.NotContains(t, findings[2].Data, "corporate_parent")
}

func TestGLEIFPlugin_Run_PaginatedChildren(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", false)
	page1Children := []leiRecord{
		makeLEI("LEI010", "Sub A", "US", false),
		makeLEI("LEI011", "Sub B", "US", false),
		makeLEI("LEI012", "Sub C", "US", false),
	}
	page2Children := []leiRecord{
		makeLEI("LEI013", "Sub D", "US", false),
		makeLEI("LEI014", "Sub E", "US", false),
		makeLEI("LEI015", "Sub F", "US", false),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case strings.Contains(r.URL.Path, "/direct-children"):
			pageNum := r.URL.Query().Get("page[number]")
			if pageNum == "2" {
				_, _ = w.Write(gleifChildrenResp(2, 2, page2Children...))
			} else {
				_, _ = w.Write(gleifChildrenResp(1, 2, page1Children...))
			}
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)
	assert.Len(t, findings, 7)
	for _, f := range findings {
		assert.Equal(t, plugins.FindingPreseed, f.Type)
		assert.NotContains(t, f.Data, "corporate_relationship")
	}
}

func TestGLEIFPlugin_Run_Deduplication(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", false)
	child := makeLEI("LEI010", "Acme Corp Duplicate", "US", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case strings.Contains(r.URL.Path, "/direct-children"):
			_, _ = w.Write(gleifChildrenResp(1, 1, child, child))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)

	preseedCount := 0
	for _, f := range findings {
		if f.Value == "Acme Corp Duplicate" && f.Type == plugins.FindingPreseed {
			preseedCount++
		}
	}
	assert.Equal(t, 1, preseedCount, "duplicate preseeds should be deduplicated")
}

func TestGLEIFPlugin_Run_ContextCanceled(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", false)
	page1 := []leiRecord{makeLEI("LEI010", "Sub A", "US", false)}

	requestCount := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		requestCount++
		if r.URL.Path == "/lei-records/LEI001" {
			_, _ = w.Write(gleifRecordResp(primary))
			return
		}
		if strings.Contains(r.URL.Path, "/direct-children") {
			_, _ = w.Write(gleifChildrenResp(1, 2, page1...))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/fuzzycompletions") {
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	p := newGLEIFPlugin(srv.URL)
	_, err := p.Run(ctx, plugins.Input{OrgName: "Acme Corp"})
	if err != nil {
		assert.ErrorIs(t, err, context.Canceled)
	}
}

func TestGLEIFPlugin_Run_PreseedData_ContainsCountry(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", false)
	child := makeLEI("LEI010", "Acme UK", "GB", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case strings.Contains(r.URL.Path, "/direct-children"):
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)

	var preseed *plugins.Finding
	for i := range findings {
		if findings[i].Type == plugins.FindingPreseed && findings[i].Value == "Acme UK" {
			preseed = &findings[i]
			break
		}
	}
	require.NotNil(t, preseed, "expected preseed finding for subsidiary")
	assert.Equal(t, "GB", preseed.Data["country"])
	assert.Equal(t, "LEI010", preseed.Data["lei"])
}

func TestGLEIFPlugin_RecordToPreseed_EnrichesOrganization(t *testing.T) {
	p := newGLEIFPlugin("")
	p.primaryName = "Acme Holdings"
	record := makeLEI("LEI010", "Acme GmbH", "DE", false)
	record.Attributes.Entity.OtherNames = []leiLegalName{{Name: "Acme Germany"}}
	record.Attributes.Entity.TransliteratedOtherNames = []leiLegalName{{Name: "ACME GMBH"}}
	record.Attributes.Entity.Industry = "Manufacturing"
	record.Attributes.Entity.KnownWebsites = []string{"https://acme.example"}
	record.Attributes.Entity.HeadquartersAddress = leiAddress{
		AddressLines: []string{"Main Street 1", "Building A"},
		City:         "Frankfurt",
		Region:       "HE",
		Country:      "DE",
		PostalCode:   "60311",
	}

	finding := p.recordToPreseed(record, "subsidiary", "Acme Holdings")

	assert.Equal(t, []string{"Acme Germany", "ACME GMBH"}, finding.Data["alternate_names"])
	assert.Equal(t, "Manufacturing", finding.Data["industry"])
	assert.Equal(t, []string{"https://acme.example"}, finding.Data["known_websites"])
	assert.Equal(t, "Main Street 1, Building A", finding.Data["street_address"])
	assert.Equal(t, "Frankfurt", finding.Data["city"])
	assert.Equal(t, "HE", finding.Data["province"])
	assert.Equal(t, "DE", finding.Data["country"])
	assert.Equal(t, "60311", finding.Data["postal_code"])
	assert.Equal(t, "https://search.gleif.org/#/record/LEI010", finding.Data["external_reference"])
	assert.Equal(t, "gleif", finding.Data["source"])
}

func TestGLEIFPlugin_RecordToPreseed_FallsBackToLegalAddress(t *testing.T) {
	p := newGLEIFPlugin("")
	record := makeLEI("LEI010", "Acme GmbH", "DE", false)
	record.Attributes.Entity.LegalAddress = leiAddress{
		AddressLines: []string{"Legal Street 2"},
		City:         "Berlin",
		Country:      "DE",
	}

	finding := p.recordToPreseed(record, "subsidiary", "Acme Holdings")

	assert.Equal(t, "Legal Street 2", finding.Data["street_address"])
	assert.Equal(t, "Berlin", finding.Data["city"])
}

func TestGLEIFPlugin_RecordToPreseed_OmitsUnavailableOptionalData(t *testing.T) {
	p := newGLEIFPlugin("")
	finding := p.recordToPreseed(makeLEI("LEI010", "Acme GmbH", "", false), "subsidiary", "")

	assert.NotContains(t, finding.Data, "alternate_names")
	assert.NotContains(t, finding.Data, "industry")
	assert.NotContains(t, finding.Data, "known_websites")
	assert.NotContains(t, finding.Data, "street_address")
}

// ── Confidence decomposition tests ──────────────────────────────────────────

func TestGLEIFPlugin_Run_ConfidenceSignals_Parent(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", true)
	parent := makeLEI("LEI_PARENT", "Acme Holdings", "US", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI_PARENT":
			_, _ = w.Write(gleifRecordResp(parent))
		case strings.Contains(r.URL.Path, "/direct-children"):
			_, _ = w.Write(gleifChildrenResp(1, 1))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)
	require.Len(t, findings, 2)

	f := findings[1]
	require.Len(t, f.Confidences, 2)
	assert.Equal(t, 15, f.Confidences[0].Score)
	assert.Contains(t, f.Confidences[0].Justification, "top candidate")
	assert.Contains(t, f.Confidences[0].Justification, "Acme Corp")
	assert.Equal(t, 50, f.Confidences[1].Score)
	assert.Contains(t, f.Confidences[1].Justification, "direct parent")
	assert.Equal(t, plugins.ConfidenceHigh, plugins.TotalConfidence(f))
	assert.False(t, plugins.NeedsReview(f), "a registered parent of the top candidate should not need review")
}

func TestGLEIFPlugin_Run_ConfidenceSignals_Sibling_DifferentJurisdiction(t *testing.T) {
	primary := makeLEI("LEI001", "Acme Corp", "US", true)
	parent := makeLEI("LEI_PARENT", "Acme Holdings", "GB", false)
	sibling := makeLEI("LEI010", "Acme Japan", "JP", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI_PARENT":
			_, _ = w.Write(gleifRecordResp(parent))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1))
		case r.URL.Path == "/lei-records/LEI_PARENT/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, primary, sibling))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme Corp"})
	require.NoError(t, err)

	// Find the sibling finding.
	var sib *plugins.Finding
	for i := range findings {
		if findings[i].Value == "Acme Japan" {
			sib = &findings[i]
		}
	}
	require.NotNil(t, sib)

	require.Len(t, sib.Confidences, 2)
	assert.Equal(t, 15, sib.Confidences[0].Score)
	assert.Equal(t, 30, sib.Confidences[1].Score)
	assert.Equal(t, 45, plugins.TotalConfidence(*sib))
	assert.True(t, plugins.NeedsReview(*sib), "sibling in different jurisdiction should need review")
}

// ── Sibling discovery tests ──────────────────────────────────────────────────

func TestGLEIFPlugin_Run_SiblingDiscovery(t *testing.T) {
	primary := makeLEI("LEI001", "Nielsen US LLC", "US", true)
	parent := makeLEI("LEI_PARENT", "Nielsen Holdings", "GB", false)
	siblingA := makeLEI("LEI010", "Nielsen Finance BV", "NL", true)
	siblingB := makeLEI("LEI011", "Nielsen Holdings Inc", "US", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI_PARENT":
			_, _ = w.Write(gleifRecordResp(parent))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1))
		case r.URL.Path == "/lei-records/LEI_PARENT/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, primary, siblingA, siblingB))
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Nielsen US LLC"})
	require.NoError(t, err)

	corporateParents := map[string]string{}
	for _, f := range findings {
		require.Equal(t, plugins.FindingPreseed, f.Type)
		assert.NotContains(t, f.Data, "corporate_relationship")
		if corporateParent, ok := f.Data["corporate_parent"].(string); ok {
			corporateParents[f.Value] = corporateParent
		}
	}
	assert.Equal(t, "Nielsen Holdings", corporateParents["Nielsen US LLC"])
	assert.Equal(t, "Nielsen Holdings", corporateParents["Nielsen Finance BV"])
	assert.Equal(t, "Nielsen Holdings", corporateParents["Nielsen Holdings Inc"])
	assert.NotContains(t, corporateParents, "Nielsen Holdings")
}

func TestGLEIFPlugin_Run_SiblingDiscovery_UltimateParent(t *testing.T) {
	primary := makeLEI("LEI001", "Acme US", "US", true)
	directParent := makeLEI("LEI_DP", "Acme Holdings", "US", true)
	ultimateParent := makeLEI("LEI_UP", "Global Corp", "US", false)
	directSibling := makeLEI("LEI010", "Acme EU", "DE", true)
	ultimateSibling := makeLEI("LEI020", "Beta Holdings", "GB", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_DP"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_UP"))
		case r.URL.Path == "/lei-records/LEI_DP":
			_, _ = w.Write(gleifRecordResp(directParent))
		case r.URL.Path == "/lei-records/LEI_UP":
			_, _ = w.Write(gleifRecordResp(ultimateParent))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1))
		case r.URL.Path == "/lei-records/LEI_DP/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, primary, directSibling))
		case r.URL.Path == "/lei-records/LEI_UP/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, directParent, ultimateSibling))
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Acme US"})
	require.NoError(t, err)

	corporateParents := map[string]string{}
	for _, f := range findings {
		if f.Type == plugins.FindingPreseed {
			assert.NotContains(t, f.Data, "corporate_relationship")
			if corporateParent, ok := f.Data["corporate_parent"].(string); ok {
				corporateParents[f.Value] = corporateParent
			}
		}
	}
	assert.Equal(t, "Acme Holdings", corporateParents["Acme US"])
	assert.Equal(t, "Acme Holdings", corporateParents["Acme EU"])
	assert.Equal(t, "Global Corp", corporateParents["Beta Holdings"])
	assert.NotContains(t, corporateParents, "Acme Holdings")
	assert.NotContains(t, corporateParents, "Global Corp")
}

func gleifSearchResp(total int, records ...leiRecord) []byte {
	last := 1
	if total == 0 {
		last = 0
	}
	return gleifChildrenResp(1, last, records...)
}

func TestGLEIFPlugin_Run_EmitsInternationalBranchOfDiscoveredChild(t *testing.T) {
	primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
	child := makeLEI("LEI010", "Qiagen AB", "SE", true)
	child.Relationships.Branches.Links = map[string]string{
		"related": "https://api.gleif.org/api/v1/lei-records/LEI010/branches",
	}
	branch := makeLEI("LEI020", "Qiagen Finland, filial av Qiagen AB", "SE", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case r.URL.Path == "/lei-records/LEI010/branches":
			_, _ = w.Write(gleifChildrenResp(1, 1, branch))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records" && r.URL.Query().Get("filter[entity.legalName]") != "":
			_, _ = w.Write(gleifSearchResp(1, primary))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
	require.NoError(t, err)

	var got *plugins.Finding
	for i := range findings {
		if findings[i].Value == branch.Attributes.Entity.LegalName.Name {
			got = &findings[i]
		}
	}
	require.NotNil(t, got)
	assert.Equal(t, "Qiagen AB", got.Data["corporate_parent"])
	assert.Equal(t, plugins.ConfidenceHigh, plugins.TotalConfidence(*got))
	assert.False(t, plugins.NeedsReview(*got))
	require.Len(t, got.Confidences, 2)
	assert.Contains(t, got.Confidences[1].Justification, "international branch of \"Qiagen AB\"")
}

func TestGLEIFPlugin_Run_EmitsResidualBrandMatchAndSkipsFundAndLinked(t *testing.T) {
	primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
	child := makeLEI("LEI010", "Qiagen AB", "SE", true)
	residual := makeLEI("LEI030", "QIAGEN DEUTSCHLAND HOLDING GMBH", "DE", false)
	residual.Relationships.DirectParent.Links = map[string]string{
		"reporting-exception": "https://evil.example/must-not-fetch",
	}
	fund := makeLEI("LEI040", "QIAGEN POLAND INVEST FUND", "PL", false)
	fund.Relationships.FundManager.Links = map[string]string{"relationship-record": "https://example.test/fund"}
	linked := makeLEI("LEI050", "QIAGEN GMBH", "DE", true)
	midName := makeLEI("LEI060", "Other Holdings QIAGEN", "DE", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records/LEI030/direct-parent-reporting-exception":
			_, _ = w.Write([]byte(`{"data":{"attributes":{"reason":"NON_PUBLIC"}}}`))
		case r.URL.Path == "/lei-records" && r.URL.Query().Get("filter[entity.legalName]") == "qiagen":
			_, _ = w.Write(gleifSearchResp(4, residual, fund, linked, midName))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
	require.NoError(t, err)

	names := gleifFindingsByValue(findings)
	got, ok := names["QIAGEN DEUTSCHLAND HOLDING GMBH"]
	require.True(t, ok)
	assert.NotContains(t, got.Data, "corporate_parent")
	assert.True(t, plugins.NeedsReview(got))
	assert.Less(t, plugins.TotalConfidence(got), 45)
	assert.Equal(t, 35, plugins.TotalConfidence(got))
	require.Len(t, got.Confidences, 2)
	assert.Equal(t, 20, got.Confidences[1].Score)
	assert.Contains(t, got.Confidences[1].Justification, "no filed parent, head-office, or fund-manager")
	assert.Contains(t, got.Confidences[1].Justification, "NON_PUBLIC")
	assert.NotContains(t, names, "QIAGEN POLAND INVEST FUND")
	assert.NotContains(t, names, "Other Holdings QIAGEN")
	assert.NotContains(t, names, "QIAGEN GMBH")
}

func TestGLEIFPlugin_Run_SkipsNameExpansionAboveContainsCap(t *testing.T) {
	primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
	child := makeLEI("LEI010", "Qiagen AB", "SE", true)
	residual := makeLEI("LEI030", "QIAGEN DEUTSCHLAND HOLDING GMBH", "DE", false)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records":
			_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 1, LastPage: 2, Total: 51}, residual))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
	require.NoError(t, err)
	for _, f := range findings {
		assert.NotEqual(t, "QIAGEN DEUTSCHLAND HOLDING GMBH", f.Value)
	}
	assert.Contains(t, gleifFindingValues(findings), "Qiagen AB")
}

func TestGLEIFPlugin_Run_SkipsShortBrandAndKeepsHierarchyOnSearchError(t *testing.T) {
	primary := makeLEI("LEI001", "IBM Corp", "US", false)
	child := makeLEI("LEI010", "IBM Child", "US", true)
	var searched atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records":
			searched.Store(true)
			http.Error(w, "nope", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := &GLEIFPlugin{client: client.NewNoRetry(), baseURL: srv.URL}
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "IBM Corp"})
	require.NoError(t, err)
	assert.False(t, searched.Load())
	assert.Contains(t, gleifFindingValues(findings), "IBM Child")
}

func TestGLEIFPlugin_Run_SearchHTTPErrorKeepsHierarchy(t *testing.T) {
	primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
	child := makeLEI("LEI010", "Qiagen AB", "SE", true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records":
			http.Error(w, "nope", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := &GLEIFPlugin{client: client.NewNoRetry(), baseURL: srv.URL}
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
	require.NoError(t, err)
	assert.Contains(t, gleifFindingValues(findings), "Qiagen AB")
	assert.Contains(t, gleifFindingValues(findings), "QIAGEN N.V.")
}

func TestGLEIFPlugin_Run_BranchesOnlyRequestedWhenAdvertised(t *testing.T) {
	t.Run("advertised only, one-hop, skips inactive", func(t *testing.T) {
		primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
		childWithBranches := makeLEI("LEI010", "Qiagen AB", "SE", true)
		childWithBranches.Relationships.Branches.Links = map[string]string{
			"related": "https://api.gleif.org/api/v1/lei-records/LEI010/branches",
		}
		childWithoutBranches := makeLEI("LEI011", "Qiagen GmbH", "DE", true)
		childEmptyBranchLink := makeLEI("LEI012", "Qiagen SAS", "FR", true)
		childEmptyBranchLink.Relationships.Branches.Links = map[string]string{"related": ""}

		activeBranch := makeLEI("LEI020", "Qiagen Finland Branch", "FI", false)
		activeBranch.Relationships.Branches.Links = map[string]string{
			"related": "https://api.gleif.org/api/v1/lei-records/LEI020/branches",
		}
		inactiveBranch := makeLEI("LEI021", "Qiagen Norway Closed Branch", "NO", false)
		inactiveBranch.Attributes.Entity.Status = "INACTIVE"

		var mu sync.Mutex
		var branchRequests []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
				_, _ = w.Write(gleifFuzzyResp("LEI001"))
			case r.URL.Path == "/lei-records/LEI001":
				_, _ = w.Write(gleifRecordResp(primary))
			case r.URL.Path == "/lei-records/LEI001/direct-children":
				_, _ = w.Write(gleifChildrenResp(1, 1, childWithBranches, childWithoutBranches, childEmptyBranchLink))
			case strings.HasSuffix(r.URL.Path, "/branches"):
				mu.Lock()
				branchRequests = append(branchRequests, r.URL.Path)
				mu.Unlock()
				if r.URL.Path == "/lei-records/LEI010/branches" {
					_, _ = w.Write(gleifChildrenResp(1, 1, activeBranch, inactiveBranch))
					return
				}
				assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
				http.NotFound(w, r)
			case r.URL.Path == "/lei-records":
				_, _ = w.Write(gleifSearchResp(0))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newGLEIFPlugin(srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
		require.NoError(t, err)

		mu.Lock()
		gotBranchRequests := append([]string(nil), branchRequests...)
		mu.Unlock()
		assert.Equal(t, []string{"/lei-records/LEI010/branches"}, gotBranchRequests)

		names := gleifFindingsByValue(findings)
		got, ok := names["Qiagen Finland Branch"]
		require.True(t, ok)
		assert.Equal(t, "Qiagen AB", got.Data["corporate_parent"])
		assert.Equal(t, plugins.ConfidenceHigh, plugins.TotalConfidence(got))
		assert.False(t, plugins.NeedsReview(got))
		assert.NotContains(t, names, "Qiagen Norway Closed Branch")
	})

	t.Run("non-404 branch fetch error keeps hierarchy", func(t *testing.T) {
		primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
		child := makeLEI("LEI010", "Qiagen AB", "SE", true)
		child.Relationships.Branches.Links = map[string]string{
			"related": "https://api.gleif.org/api/v1/lei-records/LEI010/branches",
		}
		var branchCalls atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
				_, _ = w.Write(gleifFuzzyResp("LEI001"))
			case r.URL.Path == "/lei-records/LEI001":
				_, _ = w.Write(gleifRecordResp(primary))
			case r.URL.Path == "/lei-records/LEI001/direct-children":
				_, _ = w.Write(gleifChildrenResp(1, 1, child))
			case r.URL.Path == "/lei-records/LEI010/branches":
				branchCalls.Add(1)
				http.Error(w, "upstream error", http.StatusInternalServerError)
			case r.URL.Path == "/lei-records":
				_, _ = w.Write(gleifSearchResp(0))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := &GLEIFPlugin{client: client.NewNoRetry(), baseURL: srv.URL}
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
		require.NoError(t, err)
		assert.Equal(t, int32(1), branchCalls.Load())
		values := gleifFindingValues(findings)
		assert.Contains(t, values, "QIAGEN N.V.")
		assert.Contains(t, values, "Qiagen AB")
	})
}

func TestGLEIFPlugin_Run_SiblingBranchCappedAtSiblingConfidence(t *testing.T) {
	primary := makeLEI("LEI001", "Qiagen US LLC", "US", true)
	directParent := makeLEI("LEI_PARENT", "Qiagen Holdings B.V.", "NL", true)
	directParent.Relationships.Branches.Links = map[string]string{
		"related": "https://api.gleif.org/api/v1/lei-records/LEI_PARENT/branches",
	}
	ultimateParent := makeLEI("LEI_ULT", "Qiagen Global N.V.", "NL", false)
	sibling := makeLEI("LEI_SIB", "Qiagen Sister GmbH", "DE", true)
	sibling.Relationships.Branches.Links = map[string]string{
		"related": "https://api.gleif.org/api/v1/lei-records/LEI_SIB/branches",
	}
	parentBranch := makeLEI("LEI_PBRANCH", "Qiagen Holdings UK Branch", "GB", false)
	sibBranch := makeLEI("LEI_SBRANCH", "Qiagen Sister Austria Branch", "AT", false)

	var parentBranchCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_PARENT"))
		case r.URL.Path == "/lei-records/LEI001/ultimate-parent-relationship":
			_, _ = w.Write(gleifRelationshipResp("LEI_ULT"))
		case r.URL.Path == "/lei-records/LEI_PARENT":
			_, _ = w.Write(gleifRecordResp(directParent))
		case r.URL.Path == "/lei-records/LEI_ULT":
			_, _ = w.Write(gleifRecordResp(ultimateParent))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1))
		case r.URL.Path == "/lei-records/LEI_PARENT/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, primary))
		case r.URL.Path == "/lei-records/LEI_ULT/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, directParent, sibling))
		case r.URL.Path == "/lei-records/LEI_PARENT/branches":
			parentBranchCalls.Add(1)
			_, _ = w.Write(gleifChildrenResp(1, 1, parentBranch))
		case r.URL.Path == "/lei-records/LEI_SIB/branches":
			_, _ = w.Write(gleifChildrenResp(1, 1, sibBranch))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records":
			_, _ = w.Write(gleifSearchResp(0))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Qiagen US LLC"})
	require.NoError(t, err)

	assert.Equal(t, int32(1), parentBranchCalls.Load(), "direct parent branches must be requested once under first-seen-wins")

	names := gleifFindingsByValue(findings)
	gotParentBranch, ok := names["Qiagen Holdings UK Branch"]
	require.True(t, ok)
	assert.Equal(t, 65, plugins.TotalConfidence(gotParentBranch))
	assert.False(t, plugins.NeedsReview(gotParentBranch))
	assert.Equal(t, "Qiagen Holdings B.V.", gotParentBranch.Data["corporate_parent"])

	gotSibBranch, ok := names["Qiagen Sister Austria Branch"]
	require.True(t, ok)
	assert.Equal(t, 45, plugins.TotalConfidence(gotSibBranch))
	assert.True(t, plugins.NeedsReview(gotSibBranch))
	assert.Equal(t, "Qiagen Sister GmbH", gotSibBranch.Data["corporate_parent"])
	require.Len(t, gotSibBranch.Confidences, 2)
	assert.Contains(t, gotSibBranch.Confidences[1].Justification, "international branch of sibling")
}

func TestGLEIFBrandTokens(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"QIAGEN N.V.", []string{"qiagen"}},
		{"Booking.com B.V.", []string{"booking.com"}},
		{"Skechers U.S.A., Inc.", []string{"skechers", "u.s.a"}},
		{"J.P. Morgan Securities LLC", []string{"j.p", "morgan", "securities"}},
		{"SL GREEN REALTY CORP.", []string{"sl", "green", "realty"}},
		{"Zurich Holding Company Of America, Inc.", []string{"zurich", "holding", "company", "of", "america"}},
		{"AB Electrolux", []string{"ab", "electrolux"}},
		{"Acme Pty. Ltd.", []string{"acme"}},
		{"Acme Sdn. Bhd.", []string{"acme"}},
		{"Acme, Co., Ltd.", []string{"acme"}},
		{"Acme GmbH & Co. KG", []string{"acme"}},
		{"Example Pharmacy, L.P.", []string{"example", "pharmacy"}},
		{"L'Oréal S.A.", []string{"l'oréal"}},
		{"Sotheby’s Inc.", []string{"sotheby's"}},
		{"AT&T Inc.", []string{"at&t"}},
		{"Zürich Versicherungs-Gesellschaft AG", []string{"zürich", "versicherungs", "gesellschaft"}},
		{"IBM Corp", []string{"ibm"}},
		{"Co., Ltd.", nil},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := gleifBrandTokens(tt.input)
			if len(tt.want) == 0 {
				assert.Empty(t, got)
				assert.False(t, legalNameHasBrandPrefix(tt.input, got))
				return
			}
			assert.Equal(t, tt.want, got)
			assert.True(t, legalNameHasBrandPrefix(tt.input, got))
		})
	}
}

func TestLegalNameHasBrandPrefix(t *testing.T) {
	tests := []struct {
		name      string
		legalName string
		brand     []string
		want      bool
	}{
		{"dotted brand", "BOOKING.COM LIMITED", []string{"booking.com"}, true},
		{"dotted abbreviation", "Skechers U.S.A. Europe", []string{"skechers", "u.s.a"}, true},
		{"hyphenated suffix", "Accenture-France", []string{"accenture"}, true},
		{"diacritic prefix", "Zürich Beteiligungs-AG", []string{"zürich"}, true},
		{"greek prefix rejected", "Ταμείου Επαγγελματι- κής Ασφάλισης Προσωπικού Accenture - Ν.Π.I.Δ.", []string{"accenture"}, false},
		{"cyrillic prefix rejected", "ООО Accenture", []string{"accenture"}, false},
		{"cjk prefix rejected", "株式会社 Accenture", []string{"accenture"}, false},
		{"missing leading token upper", "GREEN REALTY", []string{"sl", "green", "realty"}, false},
		{"missing leading token mixed", "Green Realty LLC", []string{"sl", "green", "realty"}, false},
		{"dot boundary preserved", "Bookingcom Ltd", []string{"booking.com"}, false},
		{"mid-name dotted brand rejected", "Other Booking.com B.V.", []string{"booking.com"}, false},
		{"empty brand rejected", "Acme Corp", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, legalNameHasBrandPrefix(tt.legalName, tt.brand))
		})
	}
}

func TestGLEIFPlugin_Run_DottedBrandAndRawPayloadExclusions(t *testing.T) {
	var seenQuery atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write([]byte(`{"data":[{"type":"fuzzycompletions","relationships":{"lei-records":{"data":{"type":"lei-records","id":"LEI001"}}}}]}`))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write([]byte(`{
				"data": {
					"id": "LEI001",
					"attributes": {
						"entity": {
							"legalName": {"name": "Booking.com B.V."},
							"legalAddress": {"country": "NL"},
							"jurisdiction": "NL",
							"status": "ACTIVE"
						}
					},
					"relationships": {
						"direct-parent": {"links": {"reporting-exception": "https://api.gleif.org/api/v1/lei-records/LEI001/direct-parent-reporting-exception"}},
						"branches": {"links": {"related": "https://api.gleif.org/api/v1/lei-records/LEI001/branches"}}
					}
				}
			}`))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write([]byte(`{
				"data": [{
					"id": "LEI010",
					"attributes": {
						"entity": {
							"legalName": {"name": "Booking.com Transport Limited"},
							"legalAddress": {"country": "GB"},
							"jurisdiction": "GB",
							"status": "ACTIVE"
						}
					},
					"relationships": {
						"direct-parent": {"links": {"relationship-record": "https://api.gleif.org/api/v1/lei-records/LEI010/direct-parent-relationship"}}
					}
				}],
				"meta": {"pagination": {"currentPage": 1, "lastPage": 1, "total": 1}}
			}`))
		case r.URL.Path == "/lei-records/LEI001/branches":
			_, _ = w.Write([]byte(`{
				"data": [{
					"id": "LEI020",
					"attributes": {
						"entity": {
							"legalName": {"name": "Booking.com (UK) Branch"},
							"legalAddress": {"country": "GB"},
							"jurisdiction": "GB",
							"status": "ACTIVE"
						}
					}
				}],
				"meta": {"pagination": {"currentPage": 1, "lastPage": 1, "total": 1}}
			}`))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records":
			seenQuery.Store(r.URL.Query().Get("filter[entity.legalName]"))
			_, _ = w.Write([]byte(`{
				"data": [
					{
						"id": "LEI030",
						"attributes": {"entity": {"legalName": {"name": "BOOKING.COM LIMITED"}, "legalAddress": {"country": "GB"}, "status": "ACTIVE"}},
						"relationships": {
							"direct-parent": {"links": {"reporting-exception": "https://api.gleif.org/api/v1/lei-records/LEI030/direct-parent-reporting-exception"}}
						}
					},
					{
						"id": "LEI031",
						"attributes": {"entity": {"legalName": {"name": "BOOKING.COM FRANCE BRANCH"}, "legalAddress": {"country": "FR"}, "status": "ACTIVE"}},
						"relationships": {
							"head-office": {"links": {"relationship-record": "https://api.gleif.org/api/v1/lei-records/LEI031/head-office-relationship"}}
						}
					},
					{
						"id": "LEI032",
						"attributes": {"entity": {"legalName": {"name": "BOOKING.COM LINKED HOLDINGS"}, "legalAddress": {"country": "US"}, "status": "ACTIVE"}},
						"relationships": {
							"ultimate-parent": {"links": {"relationship-record": "https://api.gleif.org/api/v1/lei-records/LEI032/ultimate-parent-relationship"}}
						}
					},
					{
						"id": "LEI033",
						"attributes": {"entity": {"legalName": {"name": "BOOKING.COM CAPITAL FUND"}, "legalAddress": {"country": "LU"}, "status": "ACTIVE"}},
						"relationships": {
							"fund-manager": {"links": {"relationship-record": "https://api.gleif.org/api/v1/lei-records/LEI033/fund-manager-relationship"}}
						}
					},
					{
						"id": "LEI034",
						"attributes": {"entity": {"legalName": {"name": "BOOKING.COM OLD LTD"}, "legalAddress": {"country": "GB"}, "status": "INACTIVE"}}
					}
				],
				"meta": {"pagination": {"currentPage": 1, "lastPage": 1, "total": 5}}
			}`))
		case r.URL.Path == "/lei-records/LEI030/direct-parent-reporting-exception":
			_, _ = w.Write([]byte(`{"data":{"attributes":{"reason":"NATURAL_PERSONS"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := newGLEIFPlugin(srv.URL)
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "Booking.com B.V."})
	require.NoError(t, err)

	assert.Equal(t, "booking.com", seenQuery.Load())

	names := gleifFindingsByValue(findings)
	assert.Contains(t, names, "Booking.com (UK) Branch")

	residual, ok := names["BOOKING.COM LIMITED"]
	require.True(t, ok)
	assert.True(t, plugins.NeedsReview(residual))
	assert.Equal(t, 35, plugins.TotalConfidence(residual))
	require.Len(t, residual.Confidences, 2)
	assert.Contains(t, residual.Confidences[1].Justification, "reporting exception NATURAL_PERSONS")

	assert.NotContains(t, names, "BOOKING.COM FRANCE BRANCH")
	assert.NotContains(t, names, "BOOKING.COM LINKED HOLDINGS")
	assert.NotContains(t, names, "BOOKING.COM CAPITAL FUND")
	assert.NotContains(t, names, "BOOKING.COM OLD LTD")
}

func TestGLEIFPlugin_Run_ReportingExceptionFallbackAndHostPinning(t *testing.T) {
	var evilHit atomic.Bool
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit.Store(true)
		assert.Fail(t, "SSRF: contacted untrusted reporting-exception host")
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer evilSrv.Close()

	primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
	child := makeLEI("LEI010", "Qiagen AB", "SE", true)
	residual := makeLEI("LEI030", "QIAGEN DEUTSCHLAND HOLDING GMBH", "DE", false)
	residual.Relationships.DirectParent.Links = map[string]string{
		"reporting-exception": evilSrv.URL + "/dp",
	}
	residual.Relationships.UltimateParent.Links = map[string]string{
		"reporting-exception": evilSrv.URL + "/up",
	}

	var directExcHit, ultimateExcHit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
			_, _ = w.Write(gleifFuzzyResp("LEI001"))
		case r.URL.Path == "/lei-records/LEI001":
			_, _ = w.Write(gleifRecordResp(primary))
		case r.URL.Path == "/lei-records/LEI001/direct-children":
			_, _ = w.Write(gleifChildrenResp(1, 1, child))
		case strings.HasSuffix(r.URL.Path, "/branches"):
			assert.Failf(t, "unexpected branches request", "unexpected branches request: %s", r.URL.Path)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records" && r.URL.Query().Get("filter[entity.legalName]") == "qiagen":
			_, _ = w.Write(gleifSearchResp(1, residual))
		case r.URL.Path == "/lei-records/LEI030/direct-parent-reporting-exception":
			directExcHit.Store(true)
			http.NotFound(w, r)
		case r.URL.Path == "/lei-records/LEI030/ultimate-parent-reporting-exception":
			ultimateExcHit.Store(true)
			_, _ = w.Write([]byte(`{"data":{"attributes":{"reason":"NO_LEI"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := &GLEIFPlugin{client: client.NewNoRetry(), baseURL: srv.URL}
	findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
	require.NoError(t, err)

	assert.False(t, evilHit.Load())
	assert.True(t, directExcHit.Load())
	assert.True(t, ultimateExcHit.Load())

	names := gleifFindingsByValue(findings)
	got, ok := names["QIAGEN DEUTSCHLAND HOLDING GMBH"]
	require.True(t, ok)
	require.Len(t, got.Confidences, 2)
	assert.Contains(t, got.Confidences[1].Justification, "reporting exception NO_LEI")
}

func TestGLEIFPlugin_Run_PaginatesUnlinkedSearchWithinCap(t *testing.T) {
	primary := makeLEI("LEI001", "QIAGEN N.V.", "NL", false)
	child := makeLEI("LEI010", "Qiagen AB", "SE", true)
	residualA := makeLEI("LEI030", "QIAGEN FRANCE SAS", "FR", false)
	residualA.Relationships.DirectParent.Links = nil
	residualB := makeLEI("LEI031", "QIAGEN ITALIA SRL", "IT", false)
	residualB.Relationships.DirectParent.Links = nil

	t.Run("paginates within cap", func(t *testing.T) {
		var mu sync.Mutex
		var pages []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
				_, _ = w.Write(gleifFuzzyResp("LEI001"))
			case r.URL.Path == "/lei-records/LEI001":
				_, _ = w.Write(gleifRecordResp(primary))
			case r.URL.Path == "/lei-records/LEI001/direct-children":
				_, _ = w.Write(gleifChildrenResp(1, 1, child))
			case r.URL.Path == "/lei-records":
				page := r.URL.Query().Get("page[number]")
				mu.Lock()
				pages = append(pages, page)
				mu.Unlock()
				if page == "2" {
					_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 2, PerPage: 15, Total: 25, LastPage: 2}, residualB))
					return
				}
				_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 1, PerPage: 15, Total: 25, LastPage: 2}, residualA))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newGLEIFPlugin(srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
		require.NoError(t, err)

		mu.Lock()
		gotPages := append([]string(nil), pages...)
		mu.Unlock()
		assert.Equal(t, []string{"1", "2"}, gotPages)

		names := gleifFindingsByValue(findings)
		assert.Contains(t, names, "QIAGEN FRANCE SAS")
		assert.Contains(t, names, "QIAGEN ITALIA SRL")
	})

	t.Run("context canceled between pages", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var mu sync.Mutex
		var pages []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
				_, _ = w.Write(gleifFuzzyResp("LEI001"))
			case r.URL.Path == "/lei-records/LEI001":
				_, _ = w.Write(gleifRecordResp(primary))
			case r.URL.Path == "/lei-records/LEI001/direct-children":
				_, _ = w.Write(gleifChildrenResp(1, 1, child))
			case r.URL.Path == "/lei-records":
				page := r.URL.Query().Get("page[number]")
				mu.Lock()
				pages = append(pages, page)
				mu.Unlock()
				if page == "1" {
					cancel()
					_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 1, PerPage: 15, Total: 25, LastPage: 2}, residualA))
					return
				}
				assert.Failf(t, "unexpected page request after cancel", "page=%s", page)
				http.NotFound(w, r)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newGLEIFPlugin(srv.URL)
		findings, err := p.Run(ctx, plugins.Input{OrgName: "QIAGEN N.V."})
		require.ErrorIs(t, err, context.Canceled)

		mu.Lock()
		gotPages := append([]string(nil), pages...)
		mu.Unlock()
		assert.Equal(t, []string{"1"}, gotPages)

		values := gleifFindingValues(findings)
		assert.Contains(t, values, "QIAGEN N.V.")
		assert.Contains(t, values, "Qiagen AB")
	})

	t.Run("stalled currentPage terminates at lastPage", func(t *testing.T) {
		var mu sync.Mutex
		var pages []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasPrefix(r.URL.Path, "/fuzzycompletions"):
				_, _ = w.Write(gleifFuzzyResp("LEI001"))
			case r.URL.Path == "/lei-records/LEI001":
				_, _ = w.Write(gleifRecordResp(primary))
			case r.URL.Path == "/lei-records/LEI001/direct-children":
				_, _ = w.Write(gleifChildrenResp(1, 1, child))
			case r.URL.Path == "/lei-records":
				page := r.URL.Query().Get("page[number]")
				mu.Lock()
				pages = append(pages, page)
				mu.Unlock()
				switch page {
				case "1":
					_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 0, LastPage: 2, Total: 10}, residualA))
				case "2":
					_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 0, LastPage: 2, Total: 10}, residualB))
				default:
					assert.Failf(t, "pagination failed to terminate", "unexpected page=%s", page)
					_, _ = w.Write(gleifPageResp(leiPagination{CurrentPage: 0, LastPage: 2, Total: 10}))
				}
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		p := newGLEIFPlugin(srv.URL)
		findings, err := p.Run(context.Background(), plugins.Input{OrgName: "QIAGEN N.V."})
		require.NoError(t, err)

		mu.Lock()
		gotPages := append([]string(nil), pages...)
		mu.Unlock()
		assert.Equal(t, []string{"1", "2"}, gotPages)

		names := gleifFindingsByValue(findings)
		assert.Contains(t, names, "QIAGEN FRANCE SAS")
		assert.Contains(t, names, "QIAGEN ITALIA SRL")
	})
}

func gleifPageResp(p leiPagination, records ...leiRecord) []byte {
	b, _ := json.Marshal(leiChildrenResponse{
		Data: records,
		Meta: leiMeta{Pagination: p},
	})
	return b
}

func gleifFindingsByValue(findings []plugins.Finding) map[string]plugins.Finding {
	names := make(map[string]plugins.Finding, len(findings))
	for _, f := range findings {
		names[f.Value] = f
	}
	return names
}

func gleifFindingValues(findings []plugins.Finding) []string {
	values := make([]string, len(findings))
	for i, f := range findings {
		values[i] = f.Value
	}
	return values
}
