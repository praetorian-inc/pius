package domains

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	piuscache "github.com/praetorian-inc/pius/pkg/cache"
	"github.com/praetorian-inc/pius/pkg/plugins"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var wikidataTestNow = time.Date(2026, time.August, 12, 0, 0, 0, 0, time.UTC)

type wikidataTestResponses struct {
	companies     []map[string]any
	relationships []map[string]any
	discovery     map[string][]map[string]any
	failSPARQL    map[string]int
	onSPARQL      func(property string)
	failSearch    int
	failEntities  map[string]int
	claims        []map[string]any
	entityLabels  map[string]string
}

type wikidataTestRecorder struct {
	mu            sync.Mutex
	count         int
	entityBatches [][]string
	entityProps   []string
}

func (r *wikidataTestRecorder) requestCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

func (r *wikidataTestRecorder) batchesForProps(props string) [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var batches [][]string
	for i, recorded := range r.entityProps {
		if recorded == props {
			batches = append(batches, slices.Clone(r.entityBatches[i]))
		}
	}
	return batches
}

func (r *wikidataTestRecorder) hasLabelsOnlyRequest() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Contains(r.entityProps, "labels")
}

func testWikidataPlugin() *WikidataPlugin {
	return &WikidataPlugin{now: func() time.Time { return wikidataTestNow }}
}

func newWikidataPlugin(t *testing.T, responses wikidataTestResponses) (*WikidataPlugin, func() int) {
	t.Helper()
	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	return plugin, recorder.requestCount
}

func newWikidataPluginWithRecorder(t *testing.T, responses wikidataTestResponses) (*WikidataPlugin, *wikidataTestRecorder) {
	t.Helper()
	recorder := &wikidataTestRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		action := request.URL.Query().Get("action")
		recorder.mu.Lock()
		recorder.count++
		if action == "wbgetentities" {
			recorder.entityBatches = append(recorder.entityBatches, strings.Split(request.URL.Query().Get("ids"), "|"))
			recorder.entityProps = append(recorder.entityProps, request.URL.Query().Get("props"))
		}
		recorder.mu.Unlock()

		switch action {
		case "wbsearchentities":
			if responses.failSearch != 0 {
				w.WriteHeader(responses.failSearch)
				return
			}
			results := make([]entitySearchResult, 0, len(responses.companies))
			for _, company := range responses.companies {
				results = append(results, entitySearchResult{ID: bindingEntityID(company, "entity")})
			}
			require.NoError(t, json.NewEncoder(w).Encode(entitySearchResponse{Search: results}))
			return
		case "wbgetentities":
			if status := responses.failEntities[request.URL.Query().Get("props")]; status != 0 {
				w.WriteHeader(status)
				return
			}
			writeEntityDocuments(t, w, responses.companies, responses.claims, responses.entityLabels, request.URL.Query().Get("ids"))
			return
		}

		property := sparqlDiscoveryProperty(request.URL.Query().Get("query"))
		if responses.onSPARQL != nil {
			responses.onSPARQL(property)
		}
		if status := responses.failSPARQL[property]; status != 0 {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/sparql-results+json")
		bindings := responses.relationships
		if responses.discovery != nil {
			bindings = responses.discovery[property]
			if bindings == nil {
				bindings = []map[string]any{}
			}
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"results": map[string]any{"bindings": bindings}}))
	}))
	t.Cleanup(server.Close)

	apiCache, err := piuscache.NewAPI(t.TempDir(), "wikidata")
	require.NoError(t, err)
	return &WikidataPlugin{
		httpClient: server.Client(),
		baseURL:    server.URL,
		entityURL:  server.URL,
		apiCache:   apiCache,
		now:        func() time.Time { return wikidataTestNow },
	}, recorder
}

func sparqlDiscoveryProperty(query string) string {
	switch {
	case strings.Contains(query, "p:"+wdPropertyOwner) || strings.Contains(query, "ps:"+wdPropertyOwner):
		return wdPropertyOwner
	case strings.Contains(query, "wdt:"+wdPropertyParent):
		return wdPropertyParent
	case strings.Contains(query, "wdt:"+wdPropertySubsidiary):
		return wdPropertySubsidiary
	default:
		return ""
	}
}

func writeEntityDocuments(
	t *testing.T,
	w http.ResponseWriter,
	companies []map[string]any,
	bindings []map[string]any,
	entityLabels map[string]string,
	requested string,
) {
	t.Helper()
	documents := map[string]entityDocument{}
	ensureDoc := func(id, name string) {
		if id != "" {
			if _, ok := documents[id]; !ok {
				documents[id] = entityDocument{ID: id, Labels: map[string]entityLabel{"en": {Value: name}}}
			}
		}
	}
	for _, company := range companies {
		entityID := bindingEntityID(company, "entity")
		label := entityLabels[entityID]
		if label == "" {
			label = "Acme Holdings"
		}
		doc := entityDocument{ID: entityID}
		if bindingValue(company, "matchKind") == wikidataMatchAlias {
			doc.Aliases = map[string][]entityLabel{"en": {{Value: label}}}
		} else {
			doc.Labels = map[string]entityLabel{"en": {Value: label}}
		}
		if website := bindingValue(company, "website"); website != "" {
			doc.Claims = map[string][]entityStatement{wdPropertyOfficialWebsite: {stmtStr(t, website, "normal")}}
		}
		documents[entityID] = doc
	}
	for _, binding := range bindings {
		entityID := bindingEntityID(binding, "entity")
		label := entityLabels[entityID]
		if label == "" {
			label = testEntityName(entityID)
		}
		ensureDoc(entityID, label)

		property := bindingValue(binding, "property")
		if property == "" {
			continue
		}
		claimOwnerID := entityID
		switch property {
		case wdPropertyParent, wdPropertyOwner:
			ensureDoc(bindingEntityID(binding, "value"), bindingValue(binding, "valueLabel"))
		case wdPropertySubsidiary:
			claimOwnerID = "Q1"
		}

		doc := documents[claimOwnerID]
		if doc.Claims == nil {
			doc.Claims = make(map[string][]entityStatement)
		}
		doc.Claims[property] = append(doc.Claims[property], testEntityStatement(t, binding, property))
		documents[claimOwnerID] = doc
	}

	requestedIDs := strings.Split(requested, "|")
	responseDocs := make(map[string]entityDocument, len(requestedIDs))
	for _, entityID := range requestedIDs {
		if doc, ok := documents[entityID]; ok {
			responseDocs[entityID] = doc
		}
	}
	require.NoError(t, json.NewEncoder(w).Encode(entityResponse{Entities: responseDocs}))
}

func testEntityStatement(t *testing.T, binding map[string]any, property string) entityStatement {
	t.Helper()
	var statement entityStatement
	switch property {
	case wdPropertyOfficialWebsite:
		statement = stmtStr(t, bindingValue(binding, "value"), "normal")
	case wdPropertySubsidiary:
		statement = stmtID(t, bindingEntityID(binding, "entity"), "normal")
	default:
		statement = stmtID(t, bindingEntityID(binding, "value"), "normal")
	}
	statement.ID = bindingValue(binding, "statement")
	if start := bindingValue(binding, "start"); start != "" {
		statement.Qualifiers[wdPropertyStartTime] = []entitySnak{{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, entityTimeValue{Time: start})}}}
	}
	if end := bindingValue(binding, "end"); end != "" {
		statement.Qualifiers[wdPropertyEndTime] = []entitySnak{{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, entityTimeValue{Time: end})}}}
	}
	if bindingValue(binding, "reference") != "" {
		statement.References = []entityReference{{Snaks: map[string][]entitySnak{wdPropertyReferenceURL: {{SnakType: "value"}}}}}
	}
	return statement
}

func stmtVal(t *testing.T, val any, rank string) entityStatement {
	t.Helper()
	return entityStatement{
		Rank:       rank,
		MainSnak:   entitySnak{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, val)}},
		Qualifiers: map[string][]entitySnak{},
	}
}

func stmtID(t *testing.T, entityID, rank string) entityStatement {
	t.Helper()
	return stmtVal(t, entityIDValue{ID: entityID}, rank)
}

func stmtStr(t *testing.T, value, rank string) entityStatement {
	t.Helper()
	return stmtVal(t, value, rank)
}

func propSnak(t *testing.T, amount, unit string) entitySnak {
	t.Helper()
	return entitySnak{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, entityQuantityValue{Amount: amount, Unit: unit})}}
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	return encoded
}

func bindingEntityID(b map[string]any, k string) string { return extractEntityID(bindingValue(b, k)) }
func bindingValue(b map[string]any, k string) string {
	v, _ := b[k].(map[string]string)
	return v["value"]
}
func wikidataURI(v string) map[string]string { return map[string]string{"type": "uri", "value": v} }
func wikidataLiteral(v string) map[string]string {
	return map[string]string{"type": "literal", "value": v}
}
func discoveryResult(id string) map[string]any {
	return map[string]any{"entity": wikidataURI("http://www.wikidata.org/entity/" + id)}
}

func companyResult(id, matchKind, website string) map[string]any {
	result := map[string]any{"entity": wikidataURI("http://www.wikidata.org/entity/" + id), "matchKind": wikidataLiteral(matchKind)}
	if website != "" {
		result["website"] = wikidataURI(website)
	}
	return result
}

func websiteResult(entityID, statementID, website string, referenced bool) map[string]any {
	r := map[string]any{
		"entity": wikidataURI("http://www.wikidata.org/entity/" + entityID), "property": wikidataLiteral(wdPropertyOfficialWebsite),
		"value": wikidataURI(website), "statement": wikidataURI("http://www.wikidata.org/entity/statement/" + statementID),
	}
	if referenced {
		r["reference"] = wikidataURI("http://www.wikidata.org/reference/R2")
	}
	return r
}

func subsidiaryResult(entityID, statementID, start, end string, referenced bool) map[string]any {
	return entityRelationshipResult(entityID, statementID, wdPropertySubsidiary, "Q1", "Acme Holdings", start, end, referenced)
}

func parentResult(entityID, statementID, parentID, parentName, start, end string, referenced bool) map[string]any {
	return entityRelationshipResult(entityID, statementID, wdPropertyParent, parentID, parentName, start, end, referenced)
}

func ownerResult(entityID, statementID, ownerID, ownerName, start, end string, referenced bool) map[string]any {
	return entityRelationshipResult(entityID, statementID, wdPropertyOwner, ownerID, ownerName, start, end, referenced)
}

func instanceOfResult(entityID, statementID, classID string) map[string]any {
	return entityRelationshipResult(entityID, statementID, wdPropertyInstanceOf, classID, classID, "", "", false)
}

func entityRelationshipResult(entityID, statementID, property, valueID, valueName, start, end string, referenced bool) map[string]any {
	r := map[string]any{
		"entity": wikidataURI("http://www.wikidata.org/entity/" + entityID), "property": wikidataLiteral(property),
		"value": wikidataURI("http://www.wikidata.org/entity/" + valueID), "valueLabel": wikidataLiteral(valueName),
		"statement": wikidataURI("http://www.wikidata.org/entity/statement/" + statementID),
	}
	if start != "" {
		r["start"] = wikidataLiteral(start)
	}
	if end != "" {
		r["end"] = wikidataLiteral(end)
	}
	if referenced {
		r["reference"] = wikidataURI("http://www.wikidata.org/reference/R3")
	}
	return r
}

func testEntityName(entityID string) string {
	if entityID == "Q3" {
		return "Better Widgets"
	}
	return "Acme Widgets"
}

func testSite(domain string, referenced bool) []websiteClaim {
	return []websiteClaim{{datedClaim: datedClaim{referenced: referenced}, url: "https://" + domain, domain: domain}}
}

func testEntity(id, name, domain string, rels ...relationshipClaim) entityEvidence {
	return entityEvidence{id: id, name: name, relationships: rels, websites: testSite(domain, false)}
}

func findingDomains(findings []plugins.Finding) []string {
	domains := []string{}
	for _, finding := range domainFindings(findings) {
		domains = append(domains, finding.Value)
	}
	return domains
}

func domainFindings(findings []plugins.Finding) []plugins.Finding {
	var domains []plugins.Finding
	for _, finding := range findings {
		if finding.Type == plugins.FindingDomain {
			domains = append(domains, finding)
		}
	}
	return domains
}

func basicWikidataResponses() wikidataTestResponses {
	return wikidataTestResponses{
		companies:     []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
		relationships: []map[string]any{discoveryResult("Q2")},
		claims: []map[string]any{
			websiteResult("Q2", "W1", "https://www.acmewidgets.com/about", false),
			subsidiaryResult("Q2", "S1", "", "", false),
		},
	}
}

func TestWikidataPlugin_Run_EmitsPlainLanguageEvidence(t *testing.T) {
	plugin, requestCount := newWikidataPlugin(t, basicWikidataResponses())

	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "ACME HOLDINGS INC"})
	require.NoError(t, err)
	require.Len(t, findings, 2)

	finding := findings[0]
	assert.Equal(t, plugins.FindingDomain, finding.Type)
	assert.Equal(t, "acmewidgets.com", finding.Value)
	assert.Equal(t, wikidataBaseScore, plugins.TotalConfidence(finding))
	assert.True(t, plugins.NeedsReview(finding))
	assert.Equal(t, "Q1", finding.Data["target_wikidata_id"])
	assert.Equal(t, "Q2", finding.Data["wikidata_id"])
	assert.Equal(t, "open_ended", finding.Data["relationship_status"])
	assert.Equal(t, "subsidiary", finding.Data["relationship_type"])
	require.Len(t, finding.Confidences, 1)
	assert.Equal(t,
		fmt.Sprintf(
			`Wikidata lists "Acme Widgets" as a subsidiary of "ACME HOLDINGS INC" and lists "https://www.acmewidgets.com/about" as its official website (subsidiary (%s); Wikidata items Q1 and Q2). Wikidata does not provide an end date for the relationship.`,
			wdPropertySubsidiary,
		),
		finding.Confidences[0].Justification)
	assert.Equal(t, 6, requestCount())
}

func TestWikidataPlugin_Run_ScoresReciprocalReferencedEvidence(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{
		websiteResult("Q2", "W1", "https://acmewidgets.com", true),
		subsidiaryResult("Q2", "S1", "", "", true),
		parentResult("Q2", "S2", "Q1", "Acme Holdings", "", "", true),
	}

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 2)

	assert.Equal(t, wikidataMaxScore, plugins.TotalConfidence(findings[0]))
	justification := findings[0].Confidences[0].Justification
	assert.Contains(t, justification, fmt.Sprintf("subsidiary (%s)", wdPropertySubsidiary))
	assert.Contains(t, justification, fmt.Sprintf("parent organization (%s)", wdPropertyParent))
	assert.Contains(t, justification, "both organizations' Wikidata records")
	assert.Contains(t, justification, "source references for both")

	preseed := findings[1]
	assert.Equal(t, plugins.FindingPreseed, preseed.Type)
	assert.Equal(t, wikidataBaseScore+wikidataReferenceScore+wikidataReciprocalScore, plugins.TotalConfidence(preseed))
	assert.Contains(t, preseed.Confidences[0].Justification, "source reference for the relationship")
	assert.NotContains(t, preseed.Confidences[0].Justification, "website")
}

func assertSuppressedRun(t *testing.T, responses wikidataTestResponses) {
	t.Helper()
	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.False(t, recorder.hasLabelsOnlyRequest())
	assert.Equal(t, 6, recorder.requestCount())
}

func TestWikidataPlugin_Run_ScoresOtherCurrentParentAtZero(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = append(responses.claims, parentResult("Q2", "P2", "Q3", "Other Holdings", "", "", false))
	assertSuppressedRun(t, responses)

	assessment := assessRelationship(entityEvidence{
		id: "Q2", name: "Acme Widgets",
		relationships: []relationshipClaim{{property: wdPropertySubsidiary}},
		affiliations:  []affiliationClaim{{property: wdPropertyParent, entityID: "Q3", name: "Other Holdings"}},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataOtherOwnerScore, assessment.score)
	assert.Equal(t, "conflicting", assessment.status)
	assert.NotContains(t, assessment.note, "also records this relationship as ended")
	assert.Contains(t, assessment.note, `also lists "Other Holdings" as a parent organization`)
	assert.Contains(t, assessment.note, "reviewed before treating the domain as in scope")
}

func TestWikidataPlugin_Run_ScoresUnreconciledEndedRelationshipAtTen(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = append(responses.claims, parentResult("Q2", "P1", "Q1", "Acme Holdings", "2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true))
	assertSuppressedRun(t, responses)

	assessment := assessRelationship(entityEvidence{
		id: "Q2", name: "Acme Widgets",
		relationships: []relationshipClaim{
			{property: wdPropertySubsidiary},
			{datedClaim: datedClaim{start: time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC), end: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), referenced: true}, property: wdPropertyParent},
		},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataEndedScore, assessment.score)
	assert.Equal(t, "conflicting", assessment.status)
	assert.Contains(t, assessment.note, "also records this relationship as ended")
}

func TestWikidataPlugin_Run_AllowsDatedReacquisition(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{
		websiteResult("Q2", "W1", "https://acmewidgets.com", false),
		parentResult("Q2", "S1", "Q1", "Acme Holdings", "2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true),
		parentResult("Q2", "S2", "Q1", "Acme Holdings", "2024-01-01T00:00:00Z", "", true),
	}

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 2)

	assert.Equal(t, wikidataBaseScore+wikidataReferenceScore, plugins.TotalConfidence(findings[0]))
	assert.Equal(t, "open_ended", findings[0].Data["relationship_status"])
	assert.NotContains(t, findings[0].Confidences[0].Justification, "also records this relationship as ended")
}

func TestWikidataPlugin_Run_ScoresHistoricalRelationshipsAtTen(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{
		websiteResult("Q2", "W1", "https://acmewidgets.com", false),
		parentResult("Q2", "S1", "Q1", "Acme Holdings", "2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true),
	}
	assertSuppressedRun(t, responses)

	assessment := assessRelationship(entityEvidence{
		id: "Q2", name: "Acme Widgets",
		relationships: []relationshipClaim{{
			datedClaim: datedClaim{start: time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC), end: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), referenced: true},
			property:   wdPropertyParent,
		}},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataEndedScore, assessment.score)
	assert.Equal(t, "ended", assessment.status)
	assert.Contains(t, assessment.note, "records this relationship as ended on January 2020")
}

func TestWikidataPlugin_Run_SuppressesFutureRelationships(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{
		websiteResult("Q2", "W1", "https://acmewidgets.com", false),
		parentResult("Q2", "S1", "Q1", "Acme Holdings", "2027-01-01T00:00:00Z", "", true),
	}

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
}

func TestWikidataPlugin_Run_SuppressesEndedWebsites(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims[0]["end"] = wikidataLiteral("2020-01-01T00:00:00Z")

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, plugins.FindingPreseed, findings[0].Type)
}

func TestWikidataPlugin_Run_RejectsAmbiguousCompany(t *testing.T) {
	responses := basicWikidataResponses()
	responses.companies = append(responses.companies, companyResult("Q9", wikidataMatchLabel, "https://other.example"))

	plugin, requestCount := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Equal(t, 2, requestCount())
}

func TestWikidataPlugin_Run_UsesKnownDomainToResolveAmbiguity(t *testing.T) {
	responses := basicWikidataResponses()
	responses.companies = append(responses.companies, companyResult("Q9", wikidataMatchLabel, "https://other.example"))

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings", Domain: "acme.example"})
	require.NoError(t, err)
	require.Len(t, findings, 2)
	assert.Equal(t, "Q1", findings[0].Data["target_wikidata_id"])
}

func TestWikidataPlugin_Run_CachesCompleteResults(t *testing.T) {
	plugin, requestCount := newWikidataPlugin(t, basicWikidataResponses())
	input := plugins.Input{OrgName: "Acme Holdings"}

	first, err := plugin.Run(context.Background(), input)
	require.NoError(t, err)
	second, err := plugin.Run(context.Background(), input)
	require.NoError(t, err)

	require.Len(t, first, 2)
	require.Len(t, second, 2)
	assert.Equal(t, first[0].Value, second[0].Value)
	assert.Equal(t, first[0].Confidences, second[0].Confidences)
	assert.Equal(t, first[0].Data["wikidata_id"], second[0].Data["wikidata_id"])
	assert.Equal(t, 6, requestCount())
}

func TestWikidataPlugin_Run_DeduplicatesDomainUsingStrongestEvidence(t *testing.T) {
	responses := basicWikidataResponses()
	responses.relationships = append(responses.relationships, discoveryResult("Q3"))
	responses.claims = append(responses.claims,
		websiteResult("Q3", "W3", "https://acmewidgets.com", true),
		subsidiaryResult("Q3", "S3", "", "", true),
		parentResult("Q3", "P3", "Q1", "Acme Holdings", "", "", true),
	)

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 3)

	assert.Equal(t, "Q3", findings[0].Data["wikidata_id"])
	assert.Equal(t, wikidataMaxScore, plugins.TotalConfidence(findings[0]))
}

func TestWikidataPlugin_Run_OwnedPropertyVerogenGEDmatch(t *testing.T) {
	plugin, recorder := newWikidataPluginWithRecorder(t, wikidataTestResponses{
		companies:    []map[string]any{companyResult("Q138520595", wikidataMatchLabel, "https://verogen.example")},
		discovery:    map[string][]map[string]any{wdPropertyOwner: {discoveryResult("Q53953540")}},
		entityLabels: map[string]string{"Q138520595": "Verogen, Inc.", "Q53953540": "GEDmatch"},
		claims: []map[string]any{
			instanceOfResult("Q53953540", "I1", "Q33270324"),
			instanceOfResult("Q53953540", "I2", "Q16335141"),
			ownerResult("Q53953540", "O1", "Q138520595", "Verogen, Inc.", "", "", true),
			websiteResult("Q53953540", "W1", "https://www.gedmatch.com/", true),
		},
	})

	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Verogen, Inc."})
	require.NoError(t, err)
	require.Len(t, findings, 1)

	finding := findings[0]
	assert.Equal(t, "gedmatch.com", finding.Value)
	assert.Equal(t, 45, plugins.TotalConfidence(finding))
	assert.True(t, plugins.NeedsReview(finding))
	assert.Equal(t, "owned", finding.Data["relationship_type"])
	assert.Equal(t, "GEDmatch", finding.Data["subsidiary"])
	assert.Equal(t, []string{"owned by (P127)"}, finding.Data["relationship_properties"])
	require.Len(t, finding.Confidences, 1)
	assert.True(t, strings.HasPrefix(
		finding.Confidences[0].Justification,
		`Wikidata lists "GEDmatch" as owned by "Verogen, Inc." and lists "https://www.gedmatch.com/" as its official website (owned by (P127); Wikidata items Q138520595 and Q53953540).`,
	))
	assert.Contains(t, finding.Confidences[0].Justification, "source references for both")
	assert.False(t, recorder.hasLabelsOnlyRequest())
}

func TestWikidataPlugin_DiscoverEntityIDs_QuerySelfLoopPartialAndNoCache(t *testing.T) {
	t.Run("discoveryQuery P127 clauses and validation", func(t *testing.T) {
		query := discoveryQuery("Q138520595", wdPropertyOwner)
		for _, clause := range []string{
			"p:P127", "wikibase:BestRank", "ps:P127 wd:Q138520595", "wdt:P856 ?website",
			"FILTER(?entity != wd:Q138520595)", "FILTER NOT EXISTS", "pq:P582", "FILTER(?end < NOW())", "LIMIT 500",
		} {
			assert.Contains(t, query, clause)
		}
		assert.Empty(t, discoveryQuery("Q1 } UNION { ?entity ?p ?o", wdPropertyParent))
		assert.Empty(t, discoveryQuery("Q1 } UNION { ?entity ?p ?o", wdPropertyOwner))
		assert.Empty(t, discoveryQuery("Q0", wdPropertyOwner))
		assert.Empty(t, discoveryQuery("Q248", "P999"))
		assert.NotEmpty(t, discoveryQuery("Q248", wdPropertySubsidiary))
		assert.NotEmpty(t, discoveryQuery("Q248", wdPropertyParent))
	})

	t.Run("strips self-loops with nil partialErr", func(t *testing.T) {
		for _, tc := range []struct {
			disc map[string][]map[string]any
			want []string
		}{
			{map[string][]map[string]any{wdPropertySubsidiary: {discoveryResult("Q1")}, wdPropertyParent: {discoveryResult("Q1"), discoveryResult("Q2")}, wdPropertyOwner: {discoveryResult("Q1"), discoveryResult("Q3")}}, []string{"Q2", "Q3"}},
			{map[string][]map[string]any{wdPropertyOwner: {discoveryResult("Q1")}}, []string{}},
		} {
			plugin, _ := newWikidataPlugin(t, wikidataTestResponses{discovery: tc.disc})
			ids, partialErr, err := plugin.discoverEntityIDs(context.Background(), "Q1")
			require.NoError(t, err)
			assert.NoError(t, partialErr)
			assert.Equal(t, tc.want, ids)
		}
	})

	t.Run("partial SPARQL failures (1/3 and 2/3) return partialErr and skip cache", func(t *testing.T) {
		oneFail, _ := newWikidataPlugin(t, wikidataTestResponses{
			failSPARQL: map[string]int{wdPropertySubsidiary: http.StatusBadRequest},
			discovery:  map[string][]map[string]any{wdPropertyParent: {discoveryResult("Q2")}, wdPropertyOwner: {discoveryResult("Q3")}},
		})
		ids, partialErr, err := oneFail.discoverEntityIDs(context.Background(), "Q1")
		require.NoError(t, err)
		assert.Error(t, partialErr)
		assert.ErrorContains(t, partialErr, wdPropertySubsidiary)
		assert.ErrorContains(t, partialErr, "unexpected status: 400")
		assert.Equal(t, []string{"Q2", "Q3"}, ids)

		plugin, requestCount := newWikidataPlugin(t, wikidataTestResponses{
			companies:  []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
			failSPARQL: map[string]int{wdPropertySubsidiary: http.StatusBadRequest, wdPropertyParent: http.StatusBadRequest},
			discovery:  map[string][]map[string]any{wdPropertyOwner: {discoveryResult("Q2")}},
			claims:     []map[string]any{websiteResult("Q2", "W1", "https://owned.example", false), ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false)},
		})
		ids, partialErr, err = plugin.discoverEntityIDs(context.Background(), "Q1")
		require.NoError(t, err)
		assert.Error(t, partialErr)
		assert.ErrorContains(t, partialErr, wdPropertySubsidiary)
		assert.ErrorContains(t, partialErr, wdPropertyParent)
		assert.ErrorContains(t, partialErr, "unexpected status: 400")
		assert.Equal(t, []string{"Q2"}, ids)

		before := requestCount()
		first, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		require.NoError(t, err)
		require.Len(t, first, 1)
		assert.Equal(t, "owned.example", first[0].Value)
		afterFirst := requestCount()

		second, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		require.NoError(t, err)
		require.Len(t, second, 1)
		assert.Equal(t, afterFirst-before, requestCount()-afterFirst, "partial discovery results must not be cached")
	})

	t.Run("all 3 failing returns error and Run propagates error", func(t *testing.T) {
		plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
			companies:  []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
			failSPARQL: map[string]int{wdPropertySubsidiary: http.StatusBadRequest, wdPropertyParent: http.StatusBadRequest, wdPropertyOwner: http.StatusBadRequest},
		})
		ids, partialErr, err := plugin.discoverEntityIDs(context.Background(), "Q1")
		assert.ErrorContains(t, err, "all relationship discovery queries failed")
		assert.ErrorContains(t, err, "unexpected status: 400")
		assert.NoError(t, partialErr)
		assert.Nil(t, ids)
		findings, runErr := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		assert.ErrorContains(t, runErr, "all relationship discovery queries failed")
		assert.ErrorContains(t, runErr, "unexpected status: 400")
		assert.Nil(t, findings)
	})
}

func TestWikidataPlugin_Run_PropagatesUpstreamErrorsAndReturnsNilOnNoMatch(t *testing.T) {
	withSearchError := basicWikidataResponses()
	withSearchError.failSearch = http.StatusBadRequest

	withResolveEntitiesError := basicWikidataResponses()
	withResolveEntitiesError.failEntities = map[string]int{
		"labels|aliases|claims": http.StatusBadRequest,
	}

	withEvidenceEntitiesError := basicWikidataResponses()
	withEvidenceEntitiesError.failEntities = map[string]int{
		"labels|claims": http.StatusBadRequest,
	}

	withPartialZeroDiscovered := wikidataTestResponses{
		companies:  []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
		discovery:  map[string][]map[string]any{},
		failSPARQL: map[string]int{wdPropertyOwner: http.StatusBadRequest},
	}

	withPartialSuppressedFindings := basicWikidataResponses()
	withPartialSuppressedFindings.relationships = nil
	withPartialSuppressedFindings.discovery = map[string][]map[string]any{
		wdPropertySubsidiary: {discoveryResult("Q2")},
	}
	withPartialSuppressedFindings.failSPARQL = map[string]int{
		wdPropertyOwner: http.StatusBadRequest,
	}
	withPartialSuppressedFindings.claims[1]["end"] = wikidataLiteral("2020-01-01T00:00:00Z")

	tests := []struct {
		name            string
		responses       wikidataTestResponses
		wantErrContains []string
		wantEntityProps string
	}{
		{
			name:            "wbsearchentities HTTP error propagates",
			responses:       withSearchError,
			wantErrContains: []string{"unexpected status: 400"},
		},
		{
			name:            "wbgetentities resolveCompany HTTP error propagates",
			responses:       withResolveEntitiesError,
			wantErrContains: []string{"unexpected status: 400"},
			wantEntityProps: "labels|aliases|claims",
		},
		{
			name:            "wbgetentities collectEvidence HTTP error propagates",
			responses:       withEvidenceEntitiesError,
			wantErrContains: []string{"unexpected status: 400"},
			wantEntityProps: "labels|claims",
		},
		{
			name:            "partial SPARQL failure with zero discovered entities returns error",
			responses:       withPartialZeroDiscovered,
			wantErrContains: []string{"partial discovery", wdPropertyOwner, "unexpected status: 400"},
		},
		{
			name:            "partial SPARQL failure with suppressed findings returns error",
			responses:       withPartialSuppressedFindings,
			wantErrContains: []string{"partial discovery", wdPropertyOwner, "unexpected status: 400"},
			wantEntityProps: "labels|claims",
		},
		{
			name:      "empty wbsearchentities returns nil without error",
			responses: wikidataTestResponses{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plugin, recorder := newWikidataPluginWithRecorder(t, tc.responses)
			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			assert.Nil(t, findings)
			if len(tc.wantErrContains) > 0 {
				require.Error(t, err)
				for _, substr := range tc.wantErrContains {
					assert.ErrorContains(t, err, substr)
				}
				_, cached := cachedWikidataFindings(plugin.apiCache, wikidataCacheKey("Acme Holdings", ""))
				assert.False(t, cached)
			} else {
				require.NoError(t, err)
				assert.GreaterOrEqual(t, recorder.requestCount(), 1)
			}
			if tc.wantEntityProps != "" {
				assert.NotEmpty(t, recorder.batchesForProps(tc.wantEntityProps))
			}
		})
	}

	t.Run("canceled context error unwraps via errors.Is", func(t *testing.T) {
		plugin, _ := newWikidataPlugin(t, basicWikidataResponses())
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		findings, err := plugin.Run(ctx, plugins.Input{OrgName: "Acme Holdings"})
		assert.Nil(t, findings)
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled)
	})

	t.Run("partial discovery with canceled context wraps context.Canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		responses := wikidataTestResponses{
			companies: []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
			discovery: map[string][]map[string]any{},
			onSPARQL: func(property string) {
				if property == wdPropertyParent {
					cancel()
				}
			},
		}
		plugin, _ := newWikidataPlugin(t, responses)

		findings, err := plugin.Run(ctx, plugins.Input{OrgName: "Acme Holdings"})
		assert.Nil(t, findings)
		require.Error(t, err)
		assert.ErrorContains(t, err, "partial discovery")
		assert.ErrorIs(t, err, context.Canceled)
		_, cached := cachedWikidataFindings(plugin.apiCache, wikidataCacheKey("Acme Holdings", ""))
		assert.False(t, cached)
	})

	t.Run("all relationship discovery queries fail with canceled context wraps context.Canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		responses := wikidataTestResponses{
			companies: []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
			discovery: map[string][]map[string]any{},
			failSPARQL: map[string]int{
				wdPropertySubsidiary: http.StatusBadRequest,
				wdPropertyParent:     http.StatusBadRequest,
			},
			onSPARQL: func(property string) {
				if property == wdPropertyParent {
					cancel()
				}
			},
		}
		plugin, _ := newWikidataPlugin(t, responses)

		findings, err := plugin.Run(ctx, plugins.Input{OrgName: "Acme Holdings"})
		assert.Nil(t, findings)
		require.Error(t, err)
		assert.ErrorContains(t, err, "all relationship discovery queries failed")
		assert.ErrorIs(t, err, context.Canceled)
		assert.ErrorContains(t, err, "unexpected status: 400")
		_, cached := cachedWikidataFindings(plugin.apiCache, wikidataCacheKey("Acme Holdings", ""))
		assert.False(t, cached)
	})
}

func TestWikidataPlugin_Run_BatchesEntityFetchesAt25(t *testing.T) {
	const candidateCount = 26
	ownerDisc := make([]map[string]any, 0, candidateCount)
	claims := make([]map[string]any, 0, candidateCount*2+2)
	labels := make(map[string]string, candidateCount)
	candidateIDs := make([]string, 0, candidateCount)

	for i := range candidateCount {
		id := fmt.Sprintf("Q%d", 100+i)
		candidateIDs = append(candidateIDs, id)
		labels[id] = fmt.Sprintf("Owned %02d", i)
		ownerDisc = append(ownerDisc, discoveryResult(id))
		claims = append(claims,
			ownerResult(id, fmt.Sprintf("O%d", i), "Q1", "Acme Holdings", "", "", false),
			websiteResult(id, fmt.Sprintf("W%d", i), fmt.Sprintf("https://prop%02d.example", i), false),
		)
	}
	claims = append(claims,
		ownerResult("Q125", "OX1", "Q888", "External Owner", "", "", false),
		parentResult("Q125", "PX1", "Q999", "External Parent", "", "", false),
	)

	plugin, recorder := newWikidataPluginWithRecorder(t, wikidataTestResponses{
		companies:    []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
		discovery:    map[string][]map[string]any{wdPropertyOwner: ownerDisc},
		entityLabels: labels,
		claims:       claims,
	})
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Len(t, findings, candidateCount-1)
	assert.False(t, recorder.hasLabelsOnlyRequest())
	batches := recorder.batchesForProps("labels|claims")
	require.Len(t, batches, 2)
	assert.Equal(t, []int{wikidataBatchSize, 2}, []int{len(batches[0]), len(batches[1])})

	direct, directRec := newWikidataPluginWithRecorder(t, wikidataTestResponses{entityLabels: labels, claims: claims})
	docs, err := direct.fetchEntities(context.Background(), candidateIDs, "labels|claims")
	require.NoError(t, err)
	assert.Len(t, docs, candidateCount)
	dBatches := directRec.batchesForProps("labels|claims")
	require.Len(t, dBatches, 2)
	assert.Equal(t, []int{wikidataBatchSize, 1}, []int{len(dBatches[0]), len(dBatches[1])})
}

func TestBuildFindings_DirectChildReconciliation(t *testing.T) {
	past := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	aff := func(prop, id, name string) []affiliationClaim {
		return []affiliationClaim{{property: prop, entityID: id, name: name}}
	}
	child := func(id, name, domain, relProp string, affs []affiliationClaim) entityEvidence {
		e := testEntity(id, name, domain, relationshipClaim{property: relProp})
		e.affiliations = affs
		return e
	}
	tests := []struct {
		name      string
		entities  []entityEvidence
		want      []string
		wantTypes map[string]string
	}{
		{
			"grandchild P127 + P749 to verified direct P749 child (Fox/Disney)",
			[]entityEvidence{
				testEntity("Q2", "Fox Broadcasting", "fox.example", relationshipClaim{property: wdPropertyParent}),
				child("Q3", "Fox News", "foxnews.example", wdPropertyOwner, aff(wdPropertyParent, "Q2", "Fox Broadcasting")),
			},
			[]string{"fox.example", "foxnews.example"},
			map[string]string{"fox.example": "subsidiary", "foxnews.example": "owned"},
		},
		{
			"direct P355 + competing P127 to verified direct P355 child (Walmart Chile/Lider)",
			[]entityEvidence{
				testEntity("Q2", "Walmart Chile", "walmartchile.example", relationshipClaim{property: wdPropertySubsidiary}),
				child("Q3", "Lider", "lider.example", wdPropertySubsidiary, aff(wdPropertyOwner, "Q2", "Walmart Chile")),
			},
			[]string{"lider.example", "walmartchile.example"},
			map[string]string{"walmartchile.example": "subsidiary", "lider.example": "subsidiary"},
		},
		{
			"conflicting JV intermediate suppresses grandchild (ESPN LLC)",
			[]entityEvidence{
				child("Q2", "ESPN, LLC", "espn.example", wdPropertySubsidiary, aff(wdPropertyParent, "Q99", "Hearst")),
				child("Q3", "ESPN+", "espnplus.example", wdPropertyOwner, aff(wdPropertyParent, "Q2", "ESPN, LLC")),
			},
			[]string{}, nil,
		},
		{
			"strict 1-level boundary suppresses 2nd-level great-grandchild",
			[]entityEvidence{
				testEntity("Q2", "Child", "child.example", relationshipClaim{property: wdPropertySubsidiary}),
				child("Q3", "Grandchild", "grandchild.example", wdPropertySubsidiary, aff(wdPropertyParent, "Q2", "Child")),
				child("Q4", "Great-Grandchild", "greatgrandchild.example", wdPropertyOwner, aff(wdPropertyParent, "Q3", "Grandchild")),
			},
			[]string{"child.example", "grandchild.example"}, nil,
		},
		{
			"P127-only intermediate rejected",
			[]entityEvidence{
				testEntity("Q2", "Owned Brand", "ownedbrand.example", relationshipClaim{property: wdPropertyOwner}),
				child("Q3", "Sub-Brand", "subbrand.example", wdPropertyOwner, aff(wdPropertyParent, "Q2", "Owned Brand")),
			},
			[]string{"ownedbrand.example"},
			map[string]string{"ownedbrand.example": "owned"},
		},
		{
			"conflicting intermediate with undated P355 and ended P127 suppresses both",
			[]entityEvidence{
				testEntity("Q2", "Conflicting Sub", "conflicting.example", relationshipClaim{property: wdPropertySubsidiary}, relationshipClaim{datedClaim: datedClaim{end: past}, property: wdPropertyOwner}),
				child("Q3", "Grandchild", "grandchild.example", wdPropertyOwner, aff(wdPropertyParent, "Q2", "Conflicting Sub")),
			},
			[]string{}, nil,
		},
	}

	plugin, target := testWikidataPlugin(), companyResolution{id: "Q1", matchKind: wikidataMatchLabel}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := plugin.buildFindings("Acme Holdings", target, wikidataEvidence{entities: tc.entities})
			assert.Equal(t, tc.want, findingDomains(findings))
			for _, f := range findings {
				if wantType, ok := tc.wantTypes[f.Value]; ok {
					assert.Equal(t, wantType, f.Data["relationship_type"])
				}
			}
		})
	}
}

func TestBuildFindings_OwnedFiltersAndScoring(t *testing.T) {
	plugin, target := testWikidataPlugin(), companyResolution{id: "Q1", matchKind: wikidataMatchLabel}
	past, future := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	prop := func(r float64) proportionClaim { return proportionClaim{present: true, valid: true, ratio: r} }
	runOne := func(e entityEvidence) []plugins.Finding {
		return domainFindings(plugin.buildFindings("Acme", target, wikidataEvidence{entities: []entityEvidence{e}}))
	}

	t.Run("P1107 proportion filtering", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rels []relationshipClaim
			want bool
		}{
			{"absent allowed", []relationshipClaim{{property: wdPropertyOwner}}, true},
			{"0.49 suppressed", []relationshipClaim{{property: wdPropertyOwner, proportion: prop(0.49)}}, false},
			{"0.50 allowed", []relationshipClaim{{property: wdPropertyOwner, proportion: prop(0.50)}}, true},
			{"invalid fail-closed", []relationshipClaim{{property: wdPropertyOwner, proportion: proportionClaim{present: true}}}, false},
			{"multi-claim minority suppressed", []relationshipClaim{{property: wdPropertyOwner, proportion: prop(1.0)}, {property: wdPropertyOwner, proportion: prop(0.40)}}, false},
			{"ended minority ignored after reacquisition", []relationshipClaim{
				{datedClaim: datedClaim{start: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}, property: wdPropertyOwner, proportion: prop(1.0)},
				{datedClaim: datedClaim{end: past}, property: wdPropertyOwner, proportion: prop(0.20)},
			}, true},
			{"P355 bypasses minority P1107", []relationshipClaim{{property: wdPropertySubsidiary}, {property: wdPropertyOwner, proportion: prop(0.25)}}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				assert.Equal(t, tc.want, len(runOne(testEntity("Q2", "Prop", "prop.example", tc.rels...))) == 1)
			})
		}
	})

	t.Run("P31 instance type filtering", func(t *testing.T) {
		for _, qid := range []string{"Q14296", "Q29469", "Q253623", "Q43305660", "Q11315", "Q19860854", "Q41176", "Q1021645", "Q1497364", "Q11755959"} {
			e := testEntity("Q2", "Excluded", "prop.example", relationshipClaim{property: wdPropertyOwner})
			e.instanceTypes = []string{qid}
			assert.Empty(t, runOne(e), qid)
		}
		for _, qid := range []string{"Q33270324", "Q16335141", "Q4830453", "Q11032", "Q1616075"} {
			e := testEntity("Q2", "Allowed", "prop.example", relationshipClaim{property: wdPropertyOwner})
			e.instanceTypes = []string{qid}
			assert.Len(t, runOne(e), 1, qid)
		}
		sub := testEntity("Q2", "Mall Sub", "mall.example", relationshipClaim{property: wdPropertySubsidiary})
		sub.instanceTypes = []string{"Q11315"}
		assert.Len(t, runOne(sub), 1)
	})

	t.Run("target root skip and excluded hosts on P127-only vs P355 bypass", func(t *testing.T) {
		endedStmt := stmtStr(t, "https://oldbrand.example", "normal")
		endedStmt.Qualifiers[wdPropertyEndTime] = []entitySnak{{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, entityTimeValue{Time: "+2020-01-01T00:00:00Z"})}}}
		targetRoots := extractTargetRootDomains(entityDocument{Claims: map[string][]entityStatement{
			wdPropertyOfficialWebsite: {stmtStr(t, "https://www.microsoft.com", "normal"), stmtStr(t, "https://www.bbc.co.uk", "normal"), endedStmt},
		}}, wikidataTestNow)
		mkSites := func(domains ...string) []websiteClaim {
			out := make([]websiteClaim, 0, len(domains))
			for _, d := range domains {
				out = append(out, websiteClaim{url: "https://" + d, domain: d})
			}
			return out
		}
		findings := plugin.buildFindings("Microsoft", target, wikidataEvidence{
			targetRootDomains: targetRoots,
			entities: []entityEvidence{
				{id: "Q2", name: "Owned", relationships: []relationshipClaim{{property: wdPropertyOwner}}, websites: mkSites("learn.microsoft.com", "news.bbc.co.uk", "hdl.loc.gov", "github.com", "googleprojectzero.blogspot.com", "xbox.example", "independent.co.uk", "sub.oldbrand.example")},
				{id: "Q3", name: "Sub", relationships: []relationshipClaim{{property: wdPropertySubsidiary}}, websites: mkSites("azure.microsoft.com", "github.com")},
			},
		})
		assert.Equal(t, []string{"azure.microsoft.com", "github.com", "independent.co.uk", "sub.oldbrand.example", "xbox.example"}, findingDomains(findings))
	})

	t.Run("non-current P127 suppressed and active emitted", func(t *testing.T) {
		for name, dc := range map[string]datedClaim{
			"ended": {end: past, referenced: true}, "endedUnknown": {endedUnknown: true, referenced: true},
			"future": {start: future, referenced: true}, "deprecated": {rank: "deprecated", referenced: true},
		} {
			assert.Empty(t, runOne(testEntity("Q2", name, "prop.example", relationshipClaim{datedClaim: dc, property: wdPropertyOwner})), name)
		}
		active := runOne(testEntity("Q2", "Active", "prop.example", relationshipClaim{datedClaim: datedClaim{end: future}, property: wdPropertyOwner}))
		require.Len(t, active, 1)
		assert.Equal(t, "active", active[0].Data["relationship_status"])
		assert.Equal(t, wikidataOwnedBaseScore, plugins.TotalConfidence(active[0]))
		assert.Contains(t, active[0].Confidences[0].Justification, "dates the relationship through January 2027")
	})

	t.Run("subsidiary beats owned on same domain in both processing orders", func(t *testing.T) {
		for _, pair := range [][2]string{{"Q9", "Q2"}, {"Q2", "Q9"}} {
			subID, ownedID := pair[0], pair[1]
			entities := []entityEvidence{
				{id: ownedID, name: "Owned", relationships: []relationshipClaim{{datedClaim: datedClaim{referenced: true}, property: wdPropertyOwner}}, websites: testSite("shared.example", true)},
				testEntity(subID, "Sub", "shared.example", relationshipClaim{property: wdPropertySubsidiary}),
			}
			if subID < ownedID {
				entities[0], entities[1] = entities[1], entities[0]
			}
			findings := domainFindings(plugin.buildFindings("Acme", target, wikidataEvidence{entities: entities}))
			require.Len(t, findings, 1)
			assert.Equal(t, subID, findings[0].Data["wikidata_id"])
			assert.Equal(t, "subsidiary", findings[0].Data["relationship_type"])
			assert.Equal(t, wikidataBaseScore, plugins.TotalConfidence(findings[0]))
		}
	})

	t.Run("owned vs mixed scoring and justification", func(t *testing.T) {
		for _, tc := range []struct {
			name, relType, has, notHas string
			rels                       []relationshipClaim
			siteRef                    bool
			score                      int
			props                      []string
		}{
			{"unref P127=35", "owned", "as owned by", "source reference", []relationshipClaim{{property: wdPropertyOwner}}, false, 35, []string{"owned by (P127)"}},
			{"one-ref P127=40", "owned", "part of this information", "as a subsidiary of", []relationshipClaim{{datedClaim: datedClaim{referenced: true}, property: wdPropertyOwner}}, false, 40, []string{"owned by (P127)"}},
			{"both-ref P127=45", "owned", "source references for both", "as a subsidiary of", []relationshipClaim{{datedClaim: datedClaim{referenced: true}, property: wdPropertyOwner}}, true, 45, []string{"owned by (P127)"}},
			{"mixed P355+P127=40", "subsidiary", "as a subsidiary of", "both organizations' Wikidata records", []relationshipClaim{{property: wdPropertySubsidiary}, {property: wdPropertyOwner}}, false, 40, []string{"owned by (P127)", "subsidiary (P355)"}},
			{"mixed P355+P749+P127=60", "subsidiary", "both organizations' Wikidata records", "as owned by", []relationshipClaim{
				{datedClaim: datedClaim{referenced: true}, property: wdPropertySubsidiary},
				{datedClaim: datedClaim{referenced: true}, property: wdPropertyParent},
				{datedClaim: datedClaim{referenced: true}, property: wdPropertyOwner},
			}, true, 60, []string{"owned by (P127)", "parent organization (P749)", "subsidiary (P355)"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				findings := runOne(entityEvidence{id: "Q2", name: "Prop", relationships: tc.rels, websites: testSite("prop.example", tc.siteRef)})
				require.Len(t, findings, 1)
				assert.Equal(t, tc.score, plugins.TotalConfidence(findings[0]))
				assert.Equal(t, tc.relType, findings[0].Data["relationship_type"])
				assert.Equal(t, tc.props, findings[0].Data["relationship_properties"])
				assert.Contains(t, findings[0].Confidences[0].Justification, tc.has)
				assert.NotContains(t, findings[0].Confidences[0].Justification, tc.notHas)
			})
		}
	})
}

func TestAddCandidateClaims_PreferredRank(t *testing.T) {
	t.Run("bestRankStatements", func(t *testing.T) {
		got := bestRankStatements([]entityStatement{
			{ID: "S1", Rank: "normal"}, {ID: "S2", Rank: "preferred"},
			{ID: "S3", Rank: "http://wikiba.se/ontology#PreferredRank"}, {ID: "S4", Rank: "deprecated"},
		})
		require.Len(t, got, 2)
		assert.Equal(t, []string{"S2", "S3"}, []string{got[0].ID, got[1].ID})
		assert.Empty(t, bestRankStatements([]entityStatement{{ID: "S1", Rank: "http://wikiba.se/ontology#DeprecatedRank"}}))
		normalOnly := bestRankStatements([]entityStatement{{ID: "S1", Rank: "normal"}, {ID: "S2", Rank: "deprecated"}})
		require.Len(t, normalOnly, 1)
		assert.Equal(t, "S1", normalOnly[0].ID)
	})

	plugin, target := testWikidataPlugin(), companyResolution{id: "Q1", matchKind: wikidataMatchLabel}
	runDocs := func(ids []string, docs map[string]entityDocument) []plugins.Finding {
		return plugin.buildFindings("Acme", target, wikidataEvidence{entities: buildEntityEvidence("Q1", ids, docs)})
	}
	ownedProp := func(id, rank, amount string) entityStatement {
		s := stmtID(t, id, rank)
		s.Qualifiers[wdPropertyProportion] = []entitySnak{propSnak(t, amount, wdUnitRatio)}
		return s
	}

	t.Run("P749 and P127 preferred supersede stale normal affiliations and proportions", func(t *testing.T) {
		docs := map[string]entityDocument{
			"Q1": {ID: "Q1", Labels: map[string]entityLabel{"en": {Value: "Acme"}}},
			"Q2": {ID: "Q2", Claims: map[string][]entityStatement{
				wdPropertyParent:          {stmtID(t, "Q1", "preferred"), stmtID(t, "Q99", "normal")},
				wdPropertyOfficialWebsite: {stmtStr(t, "https://zenimax.example", "normal")},
			}},
			"Q3": {ID: "Q3", Claims: map[string][]entityStatement{
				wdPropertyOwner:           {stmtID(t, "Q1", "preferred"), stmtID(t, "Q99", "normal")},
				wdPropertyInstanceOf:      {stmtID(t, "Q41176", "deprecated")}, // deprecated excluded P31 ignored
				wdPropertyOfficialWebsite: {stmtStr(t, "https://fxx.example", "normal")},
			}},
			"Q4": {ID: "Q4", Claims: map[string][]entityStatement{
				wdPropertyOwner:           {ownedProp("Q1", "preferred", "+0.15"), ownedProp("Q1", "normal", "+1")}, // Seiyu -> suppressed
				wdPropertyOfficialWebsite: {stmtStr(t, "https://seiyu.example", "normal")},
			}},
			"Q5": {ID: "Q5", Claims: map[string][]entityStatement{
				wdPropertyOwner:           {ownedProp("Q1", "preferred", "+1"), ownedProp("Q1", "normal", "+0.15")}, // majority upgrade -> emitted
				wdPropertyOfficialWebsite: {stmtStr(t, "https://majority.example", "normal")},
			}},
			"Q6": {ID: "Q6", Claims: map[string][]entityStatement{
				wdPropertyOwner:           {stmtID(t, "Q1", "normal"), stmtID(t, "Q99", "preferred")}, // preferred competing owner -> suppressed
				wdPropertyOfficialWebsite: {stmtStr(t, "https://divested.example", "normal")},
			}},
		}
		assert.Equal(t, []string{"fxx.example", "majority.example", "zenimax.example"}, findingDomains(runDocs([]string{"Q2", "Q3", "Q4", "Q5", "Q6"}, docs)))
	})

	t.Run("P856 and P355 preserve normal statements alongside preferred and exclude deprecated", func(t *testing.T) {
		docs := map[string]entityDocument{
			"Q1": {ID: "Q1", Claims: map[string][]entityStatement{
				wdPropertySubsidiary: {stmtID(t, "Q2", "preferred"), stmtID(t, "Q3", "normal"), stmtID(t, "Q4", "deprecated")},
			}},
			"Q2": {ID: "Q2", Labels: map[string]entityLabel{"en": {Value: "Sam's Club"}}, Claims: map[string][]entityStatement{
				wdPropertyOfficialWebsite: {
					stmtStr(t, "https://www.samsclub.com", "preferred"),
					stmtStr(t, "https://www.sams.com.mx", "normal"),
					stmtStr(t, "https://photo.samsclub.com", "normal"),
					stmtStr(t, "https://deprecated.samsclub.example", "deprecated"),
				},
			}},
			"Q3": {ID: "Q3", Claims: map[string][]entityStatement{wdPropertyOfficialWebsite: {stmtStr(t, "https://beta.example", "normal")}}},
			"Q4": {ID: "Q4", Claims: map[string][]entityStatement{wdPropertyOfficialWebsite: {stmtStr(t, "https://gone.example", "normal")}}},
		}
		assert.Equal(t, []string{"beta.example", "photo.samsclub.com", "sams.com.mx", "samsclub.com"}, findingDomains(runDocs([]string{"Q2", "Q3", "Q4"}, docs)))
	})
}

func TestUnknownEndDateQualifiers(t *testing.T) {
	someStmt := stmtID(t, "Q1", "normal")
	someStmt.Qualifiers[wdPropertyEndTime] = []entitySnak{{SnakType: "somevalue"}}
	noValStmt := stmtID(t, "Q1", "normal")
	noValStmt.Qualifiers[wdPropertyEndTime] = []entitySnak{{SnakType: "novalue"}}

	someClaim, noValClaim := datedClaimFromStatement(someStmt), datedClaimFromStatement(noValStmt)
	assert.True(t, someClaim.endedUnknown)
	assert.False(t, noValClaim.endedUnknown)
	assert.Equal(t, claimEnded, classifyClaim(someClaim, wikidataTestNow))
	assert.Equal(t, claimOpenEnded, classifyClaim(noValClaim, wikidataTestNow))

	endedOnly := assessRelationship(entityEvidence{
		id: "Q2", name: "Former", relationships: []relationshipClaim{{datedClaim: someClaim, property: wdPropertyOwner}},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataEndedScore, endedOnly.score)
	assert.Equal(t, "ended", endedOnly.status)
	assert.Equal(t, "Wikidata records this relationship as ended.", endedOnly.note)

	conflict := assessRelationship(entityEvidence{
		id: "Q2", name: "Reacquired?", relationships: []relationshipClaim{
			{datedClaim: someClaim, property: wdPropertyParent},
			{datedClaim: datedClaim{start: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}, property: wdPropertyParent},
		},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataEndedScore, conflict.score)
	assert.Equal(t, "conflicting", conflict.status)
	assert.Contains(t, conflict.note, "also records this relationship as ended")

	docs := map[string]entityDocument{
		"Q1": {ID: "Q1"},
		"Q2": {ID: "Q2", Claims: map[string][]entityStatement{
			wdPropertyOwner:           {someStmt},
			wdPropertyOfficialWebsite: {stmtStr(t, "https://ended-unknown.example", "normal")},
		}},
	}
	assert.Empty(t, testWikidataPlugin().buildFindings("Acme", companyResolution{id: "Q1"}, wikidataEvidence{
		entities: buildEntityEvidence("Q1", []string{"Q2"}, docs),
	}))

	timeSnak := func(raw string) entitySnak {
		return entitySnak{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, entityTimeValue{Time: raw})}}
	}
	past, future := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name         string
		snaks        []entitySnak
		wantEnd      time.Time
		wantUnknown  bool
		wantDateNote string
	}{
		{"future then past picks past", []entitySnak{timeSnak("+2027-01-01T00:00:00Z"), timeSnak("+2020-01-01T00:00:00Z")}, past, false, ""},
		{"novalue then past picks past", []entitySnak{{SnakType: "novalue"}, timeSnak("+2020-01-01T00:00:00Z")}, past, false, ""},
		{"malformed time sets endedUnknown", []entitySnak{{SnakType: "value", DataValue: entityDataValue{Value: json.RawMessage(`"bad"`)}}}, time.Time{}, true, ""},
		{"future then somevalue sets endedUnknown", []entitySnak{timeSnak("+2027-01-01T00:00:00Z"), {SnakType: "somevalue"}}, future, true, "Wikidata records this relationship as ended."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := stmtID(t, "Q1", "normal")
			s.Qualifiers[wdPropertyEndTime] = tc.snaks
			claim := datedClaimFromStatement(s)
			assert.Equal(t, tc.wantEnd, claim.end)
			assert.Equal(t, tc.wantUnknown, claim.endedUnknown)
			assert.Equal(t, claimEnded, classifyClaim(claim, wikidataTestNow))
			if tc.wantDateNote != "" {
				assert.Equal(t, tc.wantDateNote, endedRelationshipDateNote([]relationshipClaim{{datedClaim: claim, property: wdPropertyOwner}}))
			}
		})
	}
}

func TestStatementQualifierProportion(t *testing.T) {
	stmt := func(snaks ...entitySnak) entityStatement {
		return entityStatement{Qualifiers: map[string][]entitySnak{wdPropertyProportion: snaks}}
	}
	tests := []struct {
		name string
		s    entityStatement
		want proportionClaim
	}{
		{"absent", entityStatement{}, proportionClaim{}},
		{"ratio 0.49", stmt(propSnak(t, "+0.49", wdUnitRatio)), proportionClaim{present: true, valid: true, ratio: 0.49}},
		{"ratio 0.50", stmt(propSnak(t, "+0.50", wdUnitRatio)), proportionClaim{present: true, valid: true, ratio: 0.50}},
		{"ratio 1", stmt(propSnak(t, "1", wdUnitRatio)), proportionClaim{present: true, valid: true, ratio: 1.0}},
		{"ratio +5.6 Carrefour", stmt(propSnak(t, "+5.6", wdUnitRatio)), proportionClaim{present: true}},
		{"ratio +12.54 Ruangguru", stmt(propSnak(t, "+12.54", wdUnitRatio)), proportionClaim{present: true}},
		{"percent 49.9", stmt(propSnak(t, "+49.9", wdUnitPercent)), proportionClaim{present: true, valid: true, ratio: 0.499}},
		{"percent 50", stmt(propSnak(t, "+50", wdUnitPercent)), proportionClaim{present: true, valid: true, ratio: 0.50}},
		{"percent 100", stmt(propSnak(t, "+100", wdUnitPercent)), proportionClaim{present: true, valid: true, ratio: 1.0}},
		{"percent 101", stmt(propSnak(t, "+101", wdUnitPercent)), proportionClaim{present: true}},
		{"zero", stmt(propSnak(t, "0", wdUnitRatio)), proportionClaim{present: true}},
		{"negative", stmt(propSnak(t, "-0.5", wdUnitRatio)), proportionClaim{present: true}},
		{"double plus ++0.50", stmt(propSnak(t, "++0.50", wdUnitRatio)), proportionClaim{present: true}},
		{"NaN", stmt(propSnak(t, "NaN", wdUnitRatio)), proportionClaim{present: true}},
		{"Inf", stmt(propSnak(t, "+Inf", wdUnitRatio)), proportionClaim{present: true}},
		{"somevalue DFKI", stmt(entitySnak{SnakType: "somevalue"}), proportionClaim{present: true}},
		{"novalue", stmt(entitySnak{SnakType: "novalue"}), proportionClaim{present: true}},
		{"unknown unit", stmt(propSnak(t, "+0.75", "http://www.wikidata.org/entity/Q999")), proportionClaim{present: true}},
		{"multiple qualifiers", stmt(propSnak(t, "+0.80", wdUnitRatio), propSnak(t, "+0.90", wdUnitRatio)), proportionClaim{present: true}},
		{"malformed JSON", stmt(entitySnak{SnakType: "value", DataValue: entityDataValue{Value: json.RawMessage(`"bad"`)}}), proportionClaim{present: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := statementQualifierProportion(tc.s)
			assert.Equal(t, tc.want.present, got.present)
			assert.Equal(t, tc.want.valid, got.valid)
			assert.InDelta(t, tc.want.ratio, got.ratio, 1e-9)
		})
	}
}

func TestIsExcludedOwnedHost(t *testing.T) {
	for _, tc := range []struct {
		domain string
		want   bool
	}{
		{"hdl.loc.gov", true}, {"library.pressdisplay.com", true}, {"web.archive.org", true},
		{"play.google.com", true}, {"apps.apple.com", true}, {"github.com", true},
		{"org.github.com", true}, {"googleprojectzero.blogspot.com", true}, {"www.youtube.com", true},
		{"notgithub.com", false}, {"myarchive.org", false}, {"gedmatch.com", false}, {"", false},
	} {
		t.Run(tc.domain, func(t *testing.T) {
			assert.Equal(t, tc.want, isExcludedOwnedHost(tc.domain))
		})
	}
}

func TestCompanyNameVariants(t *testing.T) {
	assert.Equal(t, []string{"ROCKWELL AUTOMATION Inc.", "ROCKWELL AUTOMATION", "Rockwell Automation"}, companyNameVariants("  ROCKWELL  AUTOMATION Inc.  "))
	assert.Equal(t, []string{"COMPAGNIE FINANCIÈRE LAZARD FRÈRES", "Compagnie Financière Lazard Frères"}, companyNameVariants("COMPAGNIE FINANCIÈRE LAZARD FRÈRES"))
}

func TestSelectCompany(t *testing.T) {
	documents := map[string]entityDocument{
		"Q1": {
			ID:      "Q1",
			Aliases: map[string][]entityLabel{"en": {{Value: "Acme Holdings"}}},
			Claims:  map[string][]entityStatement{wdPropertyOfficialWebsite: {stmtStr(t, "https://acme.example", "normal")}},
		},
		"Q2": {ID: "Q2", Labels: map[string]entityLabel{"en": {Value: "Acme Holdings"}}},
	}
	variants := []string{"Acme Holdings"}
	assert.Equal(t, companyResolution{id: "Q1", matchKind: wikidataMatchAlias}, selectCompany(documents, variants, "acme.example"))
	assert.Equal(t, companyResolution{id: "Q2", matchKind: wikidataMatchLabel}, selectCompany(documents, variants, ""))

	idnDocs := map[string]entityDocument{
		"Q3": {ID: "Q3", Labels: map[string]entityLabel{"en": {Value: "München Holdings"}}, Claims: map[string][]entityStatement{wdPropertyOfficialWebsite: {stmtStr(t, "https://münchen.example/", "normal")}}},
		"Q4": {ID: "Q4", Labels: map[string]entityLabel{"en": {Value: "München Holdings"}}},
	}
	assert.Equal(t, companyResolution{}, selectCompany(idnDocs, []string{"München Holdings"}, ""))
	assert.Equal(t, companyResolution{id: "Q3", matchKind: wikidataMatchLabel}, selectCompany(idnDocs, []string{"München Holdings"}, "münchen.example"))
	assert.Equal(t, companyResolution{id: "Q3", matchKind: wikidataMatchLabel}, selectCompany(idnDocs, []string{"München Holdings"}, "www.münchen.example"))
	assert.False(t, websiteMatchesDomain("not-a-url", "www."))
	assert.False(t, websiteMatchesDomain("not-a-url", "   "))
}

func TestClassifyClaim(t *testing.T) {
	for _, tc := range []struct {
		name     string
		claim    datedClaim
		expected claimState
	}{
		{"open ended", datedClaim{}, claimOpenEnded},
		{"active until future end", datedClaim{end: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}, claimActive},
		{"future start", datedClaim{start: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}, claimFuture},
		{"past end", datedClaim{end: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}, claimEnded},
		{"unknown end", datedClaim{endedUnknown: true}, claimEnded},
		{"deprecated", datedClaim{rank: "http://wikiba.se/ontology#DeprecatedRank"}, claimDeprecated},
	} {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.expected, classifyClaim(tc.claim, wikidataTestNow)) })
	}
}

func TestParseWikidataTime(t *testing.T) {
	assert.Equal(t, time.Date(2018, time.August, 1, 0, 0, 0, 0, time.UTC), parseWikidataTime("+2018-08-00T00:00:00Z"))
	assert.True(t, parseWikidataTime("unknown").IsZero())
}

func TestExtractDomainFromURL(t *testing.T) {
	for _, tc := range []struct {
		name, url, expected string
	}{
		{"normalizes host", "https://WWW.Example.COM:443/path", "example.com"},
		{"GEDmatch www slash", "https://WWW.GEDmatch.com/", "gedmatch.com"},
		{"plain https", "https://acme.example", "acme.example"},
		{"http scheme", "http://sub.acme.example/path", "sub.acme.example"},
		{"punycode host", "https://xn--nxasmq6b.com", "xn--nxasmq6b.com"},
		{"punycode TLD", "https://example.xn--p1ai", "example.xn--p1ai"},
		{"Greek IDN label", "https://φ.google.com/", "xn--7xa.google.com"},
		{"Unicode IDN host", "https://münchen.example/", "xn--mnchen-3ya.example"},
		{"Unicode IDN TLD", "https://example.рф/", "example.xn--p1ai"},
		{"strips trailing dot", "https://acme.example./", "acme.example"},
		{"rejects bare text", "example.com", ""},
		{"rejects localhost", "https://localhost", ""},
		{"rejects ftp", "ftp://files.acme.example", ""},
		{"rejects mailto", "mailto:info@acme.example", ""},
		{"rejects javascript", "javascript:alert(1)", ""},
		{"rejects IPv4", "http://127.0.0.1", ""},
		{"rejects hex IPv4", "http://0x7f.0x0.0x0.0x1", ""},
		{"rejects IPv6", "https://[::1]", ""},
		{"rejects empty label", "https://foo..bar.com", ""},
		{"rejects numeric TLD", "https://foo.123", ""},
		{"rejects single-letter TLD", "https://foo.a", ""},
		{"rejects alphanumeric TLD", "https://foo.1a", ""},
		{"rejects hyphenated TLD", "https://foo.a-b", ""},
		{"rejects empty punycode TLD", "https://foo.xn--", ""},
		{"rejects leading hyphen", "https://-bad.example.com", ""},
		{"rejects trailing hyphen", "https://bad-.example.com", ""},
		{"rejects 64-byte label", "https://" + strings.Repeat("a", 64) + ".com", ""},
	} {
		t.Run(tc.name, func(t *testing.T) { assert.Equal(t, tc.expected, extractDomainFromURL(tc.url)) })
	}
}

func TestWikidataPlugin_Run_EmitsPreseedWithoutWebsite(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{subsidiaryResult("Q2", "S1", "", "", false)}

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "ACME HOLDINGS INC"})
	require.NoError(t, err)
	require.Len(t, findings, 1)

	finding := findings[0]
	assert.Equal(t, plugins.FindingPreseed, finding.Type)
	assert.Equal(t, "Acme Widgets", finding.Value)
	assert.Equal(t, "organization-name", finding.Data["preseed_type"])
	assert.Equal(t, "Acme Widgets", finding.Data["preseed_title"])
	assert.Equal(t, wikidataBaseScore, plugins.TotalConfidence(finding))
	assert.True(t, plugins.NeedsReview(finding))
	require.Len(t, finding.Confidences, 1)
	assert.Equal(t,
		`Wikidata lists "Acme Widgets" as a subsidiary of "ACME HOLDINGS INC" (subsidiary (P355); Wikidata items Q1 and Q2). Wikidata does not provide an end date for the relationship.`,
		finding.Confidences[0].Justification)
}

func TestWikidataPlugin_Run_DeduplicatesPreseedsByName(t *testing.T) {
	responses := basicWikidataResponses()
	responses.relationships = append(responses.relationships, discoveryResult("Q10"))
	responses.claims = []map[string]any{
		subsidiaryResult("Q2", "S1", "", "", false),
		subsidiaryResult("Q10", "S10", "", "", true),
	}

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, "Q10", findings[0].Data["wikidata_id"])
}

func TestIsPreseedCandidate(t *testing.T) {
	orgName := "ACME HOLDINGS INC"
	selfNames := []string{
		companyNameKey(orgName),
		companyNameKey(canonicalCompanyName(orgName)),
		companyNameKey("Acme Holdings"),
	}
	openEnded := relationshipAssessment{hasRelationship: true, status: "open_ended", score: wikidataBaseScore}
	active := relationshipAssessment{hasRelationship: true, status: "active", score: wikidataBaseScore}
	owned := relationshipAssessment{hasRelationship: true, status: "open_ended", score: wikidataBaseScore, ownedOnly: true}

	tests := []struct {
		name       string
		entity     entityEvidence
		assessment relationshipAssessment
		expected   bool
	}{
		{"labeled open ended", entityEvidence{id: "Q2", name: "Acme Widgets"}, openEnded, true},
		{"active", entityEvidence{id: "Q2", name: "Acme Widgets"}, active, true},
		{"owned only", entityEvidence{id: "Q2", name: "Acme Widgets"}, owned, false},
		{"ended", entityEvidence{id: "Q2", name: "Acme Widgets"}, relationshipAssessment{status: "ended"}, false},
		{"conflicting", entityEvidence{id: "Q2", name: "Acme Widgets"}, relationshipAssessment{status: "conflicting"}, false},
		{"target itself", entityEvidence{id: "Q1", name: "Acme Widgets"}, openEnded, false},
		{"unlabeled", entityEvidence{id: "Q2", name: "Q2"}, openEnded, false},
		{"target label", entityEvidence{id: "Q2", name: "acme  holdings"}, openEnded, false},
		{"org name", entityEvidence{id: "Q2", name: " ACME HOLDINGS INC "}, openEnded, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, isPreseedCandidate(test.entity, "Q1", test.assessment, selfNames))
		})
	}
}

func TestBetterWikidataFinding_PrefersLowestQIDOnTie(t *testing.T) {
	newTiedFinding := func(id string) plugins.Finding {
		finding := plugins.Finding{Data: map[string]any{"wikidata_id": id}}
		plugins.AddConfidence(&finding, wikidataBaseScore, "tie")
		return finding
	}
	q9, q10 := newTiedFinding("Q9"), newTiedFinding("Q10")

	assert.True(t, betterWikidataFinding(q9, q10))
	assert.False(t, betterWikidataFinding(q10, q9))
}
