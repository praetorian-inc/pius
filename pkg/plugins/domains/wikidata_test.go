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

const (
	wikidataClaimWebsite    = "website"
	wikidataClaimParent     = "parent"
	wikidataClaimSubsidiary = "subsidiary"
	wikidataClaimOwner      = "owner"
	wikidataClaimInstanceOf = "instance_of"
)

type wikidataTestResponses struct {
	companies           []map[string]any
	relationships       []map[string]any
	subsidiaryDiscovery []map[string]any
	parentDiscovery     []map[string]any
	ownerDiscovery      []map[string]any
	failSPARQL          map[string]int
	claims              []map[string]any
	entityLabels        map[string]string
}

type wikidataTestRecorder struct {
	mu            sync.Mutex
	count         int
	entityBatches [][]string
	entityProps   []string
	sparqlQueries []string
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
	for i, recordedProps := range r.entityProps {
		if recordedProps == props {
			batches = append(batches, slices.Clone(r.entityBatches[i]))
		}
	}
	return batches
}

func (r *wikidataTestRecorder) recordedEntityProps() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.entityProps)
}

func (r *wikidataTestRecorder) hasLabelsOnlyRequest() bool {
	return slices.Contains(r.recordedEntityProps(), "labels")
}

func (r *wikidataTestRecorder) recordedSPARQLQueries() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sparqlQueries)
}

func newWikidataPlugin(t *testing.T, responses wikidataTestResponses) (*WikidataPlugin, func() int) {
	t.Helper()
	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	return plugin, recorder.requestCount
}

func newWikidataPluginWithRecorder(
	t *testing.T,
	responses wikidataTestResponses,
) (*WikidataPlugin, *wikidataTestRecorder) {
	t.Helper()

	recorder := &wikidataTestRecorder{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		recorder.mu.Lock()
		recorder.count++
		action := request.URL.Query().Get("action")
		switch action {
		case "wbgetentities":
			recorder.entityBatches = append(recorder.entityBatches, strings.Split(request.URL.Query().Get("ids"), "|"))
			recorder.entityProps = append(recorder.entityProps, request.URL.Query().Get("props"))
		case "":
			recorder.sparqlQueries = append(recorder.sparqlQueries, request.URL.Query().Get("query"))
		}
		recorder.mu.Unlock()

		switch action {
		case "wbsearchentities":
			writeEntitySearchResults(t, w, responses.companies)
			return
		case "wbgetentities":
			writeEntityDocuments(
				t,
				w,
				responses.companies,
				responses.claims,
				responses.entityLabels,
				request.URL.Query().Get("ids"),
			)
			return
		}

		query := request.URL.Query().Get("query")
		property := sparqlDiscoveryProperty(query)
		if status := responses.failSPARQL[property]; status != 0 {
			w.WriteHeader(status)
			return
		}

		w.Header().Set("Content-Type", "application/sparql-results+json")
		switch property {
		case wdPropertySubsidiary:
			writeWikidataResponse(t, w, discoveryResponse(responses.subsidiaryDiscovery, responses.relationships))
		case wdPropertyParent:
			writeWikidataResponse(t, w, discoveryResponse(responses.parentDiscovery, responses.relationships))
		case wdPropertyOwner:
			writeWikidataResponse(t, w, discoveryResponse(responses.ownerDiscovery, responses.relationships))
		default:
			writeWikidataResponse(t, w, responses.relationships)
		}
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

func discoveryResponse(specific, fallback []map[string]any) []map[string]any {
	if specific != nil {
		return specific
	}
	return fallback
}

func writeEntitySearchResults(t *testing.T, w http.ResponseWriter, companies []map[string]any) {
	t.Helper()
	results := make([]entitySearchResult, 0, len(companies))
	for _, company := range companies {
		results = append(results, entitySearchResult{ID: bindingEntityID(company, "entity")})
	}
	require.NoError(t, json.NewEncoder(w).Encode(entitySearchResponse{Search: results}))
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
	for _, company := range companies {
		entityID := bindingEntityID(company, "entity")
		matchKind := bindingValue(company, "matchKind")
		label := entityLabels[entityID]
		if label == "" {
			label = bindingValue(company, "label")
		}
		if label == "" {
			label = "Acme Holdings"
		}
		document := entityDocument{ID: entityID}
		switch matchKind {
		case wikidataMatchAlias:
			document.Aliases = map[string][]entityLabel{"en": {{Value: label}}}
		default:
			document.Labels = map[string]entityLabel{"en": {Value: label}}
		}
		if website := bindingValue(company, "website"); website != "" {
			document.Claims = map[string][]entityStatement{
				wdPropertyOfficialWebsite: {{
					Rank:     "normal",
					MainSnak: entitySnak{SnakType: "value", DataValue: entityDataValue{Value: mustJSON(t, website)}},
				}},
			}
		}
		documents[entityID] = document
	}
	for _, binding := range bindings {
		entityID := bindingEntityID(binding, "entity")
		ensureTestDocument(documents, entityID, resolveTestEntityLabel(entityID, binding, entityLabels))

		claimType := bindingValue(binding, "claimType")
		property := ""
		claimOwnerID := entityID
		switch claimType {
		case wikidataClaimWebsite:
			property = wdPropertyOfficialWebsite
		case wikidataClaimParent:
			property = wdPropertyParent
			parentID := bindingEntityID(binding, "value")
			ensureTestDocument(documents, parentID, resolveRelatedEntityLabel(parentID, binding, entityLabels))
		case wikidataClaimOwner:
			property = wdPropertyOwner
			ownerID := bindingEntityID(binding, "value")
			ensureTestDocument(documents, ownerID, resolveRelatedEntityLabel(ownerID, binding, entityLabels))
		case wikidataClaimSubsidiary:
			property = wdPropertySubsidiary
			claimOwnerID = bindingEntityID(binding, "value")
			if claimOwnerID == "" {
				claimOwnerID = "Q1"
			}
			ensureTestDocument(documents, claimOwnerID, resolveRelatedEntityLabel(claimOwnerID, binding, entityLabels))
		case wikidataClaimInstanceOf:
			property = wdPropertyInstanceOf
		}
		if property == "" {
			continue
		}

		document := documents[claimOwnerID]
		if document.Claims == nil {
			document.Claims = make(map[string][]entityStatement)
		}
		document.Claims[property] = append(document.Claims[property], testEntityStatement(t, binding, claimType))
		documents[claimOwnerID] = document
	}

	requestedIDs := strings.Split(requested, "|")
	responseDocuments := make(map[string]entityDocument, len(requestedIDs))
	for _, entityID := range requestedIDs {
		if document, ok := documents[entityID]; ok {
			responseDocuments[entityID] = document
		}
	}
	require.NoError(t, json.NewEncoder(w).Encode(entityResponse{Entities: responseDocuments}))
}

func resolveTestEntityLabel(entityID string, binding map[string]any, labels map[string]string) string {
	if label := labels[entityID]; label != "" {
		return label
	}
	if label := bindingValue(binding, "entityLabel"); label != "" {
		return label
	}
	return testEntityName(entityID)
}

func resolveRelatedEntityLabel(entityID string, binding map[string]any, labels map[string]string) string {
	if label := labels[entityID]; label != "" {
		return label
	}
	if label := bindingValue(binding, "valueLabel"); label != "" {
		return label
	}
	return testEntityName(entityID)
}

func ensureTestDocument(documents map[string]entityDocument, entityID, name string) {
	if entityID == "" {
		return
	}
	if _, ok := documents[entityID]; ok {
		return
	}
	documents[entityID] = entityDocument{
		ID:     entityID,
		Labels: map[string]entityLabel{"en": {Value: name}},
	}
}

func testEntityStatement(t *testing.T, binding map[string]any, claimType string) entityStatement {
	t.Helper()
	value := bindingValue(binding, "value")
	switch claimType {
	case wikidataClaimParent, wikidataClaimOwner, wikidataClaimInstanceOf:
		value = bindingEntityID(binding, "value")
	case wikidataClaimSubsidiary:
		value = bindingEntityID(binding, "entity")
	}

	rank := bindingValue(binding, "rank")
	if rank == "" || rank == "http://wikiba.se/ontology#NormalRank" {
		rank = "normal"
	}

	statement := entityStatement{
		ID:         bindingValue(binding, "statement"),
		Rank:       rank,
		MainSnak:   entitySnak{SnakType: "value"},
		Qualifiers: make(map[string][]entitySnak),
	}
	if claimType == wikidataClaimWebsite {
		statement.MainSnak.DataValue.Value = mustJSON(t, value)
	} else {
		statement.MainSnak.DataValue.Value = mustJSON(t, entityIDValue{ID: value})
	}
	if start := bindingValue(binding, "start"); start != "" {
		statement.Qualifiers[wdPropertyStartTime] = []entitySnak{{
			SnakType:  "value",
			DataValue: entityDataValue{Value: mustJSON(t, entityTimeValue{Time: start})},
		}}
	}
	if end := bindingValue(binding, "end"); end != "" {
		statement.Qualifiers[wdPropertyEndTime] = []entitySnak{{
			SnakType:  "value",
			DataValue: entityDataValue{Value: mustJSON(t, entityTimeValue{Time: end})},
		}}
	}
	if proportions, ok := binding["proportions"].([]entitySnak); ok && len(proportions) > 0 {
		statement.Qualifiers[wdPropertyProportion] = proportions
	}
	if bindingValue(binding, "reference") != "" {
		statement.References = []entityReference{{
			Snaks: map[string][]entitySnak{wdPropertyReferenceURL: {{SnakType: "value"}}},
		}}
	}
	return statement
}

func mustJSON(t *testing.T, value any) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	return encoded
}

func bindingEntityID(binding map[string]any, key string) string {
	return extractEntityID(bindingValue(binding, key))
}

func bindingValue(binding map[string]any, key string) string {
	value, _ := binding[key].(map[string]string)
	return value["value"]
}

func writeWikidataResponse(t *testing.T, w http.ResponseWriter, bindings []map[string]any) {
	t.Helper()
	require.NoError(t, json.NewEncoder(w).Encode(map[string]any{
		"results": map[string]any{"bindings": bindings},
	}))
}

func wikidataURI(value string) map[string]string {
	return map[string]string{"type": "uri", "value": value}
}

func wikidataLiteral(value string) map[string]string {
	return map[string]string{"type": "literal", "value": value}
}

func companyResult(id, matchKind, website string) map[string]any {
	result := map[string]any{
		"entity":    wikidataURI("http://www.wikidata.org/entity/" + id),
		"matchKind": wikidataLiteral(matchKind),
	}
	if website != "" {
		result["website"] = wikidataURI(website)
	}
	return result
}

func relationshipResult(
	entityID string,
	entityName string,
	statementID string,
	property string,
	start string,
	end string,
	referenced bool,
) map[string]any {
	result := map[string]any{
		"entity":      wikidataURI("http://www.wikidata.org/entity/" + entityID),
		"entityLabel": wikidataLiteral(entityName),
		"statement":   wikidataURI("http://www.wikidata.org/entity/statement/" + statementID),
		"property":    wikidataLiteral(property),
		"rank":        wikidataURI("http://wikiba.se/ontology#NormalRank"),
	}
	if start != "" {
		result["start"] = wikidataLiteral(start)
	}
	if end != "" {
		result["end"] = wikidataLiteral(end)
	}
	if referenced {
		result["reference"] = wikidataURI("http://www.wikidata.org/reference/R1")
	}
	return result
}

func websiteResult(
	entityID string,
	statementID string,
	website string,
	referenced bool,
) map[string]any {
	result := map[string]any{
		"entity":      wikidataURI("http://www.wikidata.org/entity/" + entityID),
		"entityLabel": wikidataLiteral(testEntityName(entityID)),
		"claimType":   wikidataLiteral(wikidataClaimWebsite),
		"value":       wikidataURI(website),
		"statement":   wikidataURI("http://www.wikidata.org/entity/statement/" + statementID),
		"rank":        wikidataURI("http://wikiba.se/ontology#NormalRank"),
	}
	if referenced {
		result["reference"] = wikidataURI("http://www.wikidata.org/reference/R2")
	}
	return result
}

func subsidiaryResult(
	entityID string,
	statementID string,
	start string,
	end string,
	referenced bool,
) map[string]any {
	return entityRelationshipResult(
		entityID,
		statementID,
		wikidataClaimSubsidiary,
		"Q1",
		"Acme Holdings",
		start,
		end,
		referenced,
	)
}

func parentResult(
	entityID string,
	statementID string,
	parentID string,
	parentName string,
	start string,
	end string,
	referenced bool,
) map[string]any {
	return entityRelationshipResult(
		entityID,
		statementID,
		wikidataClaimParent,
		parentID,
		parentName,
		start,
		end,
		referenced,
	)
}

func ownerResult(
	entityID string,
	statementID string,
	ownerID string,
	ownerName string,
	start string,
	end string,
	referenced bool,
) map[string]any {
	return entityRelationshipResult(
		entityID,
		statementID,
		wikidataClaimOwner,
		ownerID,
		ownerName,
		start,
		end,
		referenced,
	)
}

func instanceOfResult(entityID, statementID, classID string) map[string]any {
	return entityRelationshipResult(
		entityID,
		statementID,
		wikidataClaimInstanceOf,
		classID,
		classID,
		"",
		"",
		false,
	)
}

func discoveryResult(entityID string) map[string]any {
	return map[string]any{
		"entity": wikidataURI("http://www.wikidata.org/entity/" + entityID),
	}
}

func withRank(binding map[string]any, rank string) map[string]any {
	binding["rank"] = wikidataLiteral(rank)
	return binding
}

func withProportions(binding map[string]any, snaks ...entitySnak) map[string]any {
	binding["proportions"] = snaks
	return binding
}

func proportionValueSnak(t *testing.T, amount, unit string) entitySnak {
	t.Helper()
	return entitySnak{
		SnakType: "value",
		DataValue: entityDataValue{
			Value: mustJSON(t, entityQuantityValue{Amount: amount, Unit: unit}),
		},
	}
}

func findingDomains(findings []plugins.Finding) []string {
	domains := make([]string, 0, len(findings))
	for _, finding := range findings {
		domains = append(domains, finding.Value)
	}
	return domains
}

func ownedCandidateResponses(ownerClaim map[string]any, extraClaims ...map[string]any) wikidataTestResponses {
	claims := []map[string]any{
		websiteResult("Q2", "W1", "https://ownedprop.example", false),
		ownerClaim,
	}
	claims = append(claims, extraClaims...)
	return wikidataTestResponses{
		companies: []map[string]any{
			companyResult("Q1", wikidataMatchLabel, "https://acme.example"),
		},
		subsidiaryDiscovery: []map[string]any{},
		parentDiscovery:     []map[string]any{},
		ownerDiscovery:      []map[string]any{discoveryResult("Q2")},
		claims:              claims,
	}
}

func entityRelationshipResult(
	entityID string,
	statementID string,
	claimType string,
	valueID string,
	valueName string,
	start string,
	end string,
	referenced bool,
) map[string]any {
	result := map[string]any{
		"entity":      wikidataURI("http://www.wikidata.org/entity/" + entityID),
		"entityLabel": wikidataLiteral(testEntityName(entityID)),
		"claimType":   wikidataLiteral(claimType),
		"value":       wikidataURI("http://www.wikidata.org/entity/" + valueID),
		"valueLabel":  wikidataLiteral(valueName),
		"statement":   wikidataURI("http://www.wikidata.org/entity/statement/" + statementID),
		"rank":        wikidataURI("http://wikiba.se/ontology#NormalRank"),
	}
	if start != "" {
		result["start"] = wikidataLiteral(start)
	}
	if end != "" {
		result["end"] = wikidataLiteral(end)
	}
	if referenced {
		result["reference"] = wikidataURI("http://www.wikidata.org/reference/R3")
	}
	return result
}

func testEntityName(entityID string) string {
	if entityID == "Q3" {
		return "Better Widgets"
	}
	return "Acme Widgets"
}

func basicWikidataResponses() wikidataTestResponses {
	return wikidataTestResponses{
		companies: []map[string]any{
			companyResult("Q1", wikidataMatchLabel, "https://acme.example"),
		},
		relationships: []map[string]any{
			relationshipResult("Q2", "Acme Widgets", "S1", wdPropertySubsidiary, "", "", false),
		},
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
	require.Len(t, findings, 1)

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
	require.Len(t, findings, 1)

	assert.Equal(t, wikidataMaxScore, plugins.TotalConfidence(findings[0]))
	justification := findings[0].Confidences[0].Justification
	assert.Contains(t, justification, fmt.Sprintf("subsidiary (%s)", wdPropertySubsidiary))
	assert.Contains(t, justification, fmt.Sprintf("parent organization (%s)", wdPropertyParent))
	assert.Contains(t, justification, "both organizations' Wikidata records")
	assert.Contains(t, justification, "source references for both")
}

func TestWikidataPlugin_Run_ScoresOtherCurrentParentAtZero(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = append(responses.claims,
		parentResult("Q2", "P2", "Q3", "Other Holdings", "", "", false),
	)

	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.False(t, recorder.hasLabelsOnlyRequest(), "suppressed conflicting entities must not trigger extra props=labels requests")
	assert.Equal(t, 6, recorder.requestCount())

	assessment := assessRelationship(entityEvidence{
		id:   "Q2",
		name: "Acme Widgets",
		relationships: []relationshipClaim{
			{datedClaim: datedClaim{statement: "S1", rank: "normal"}, property: wdPropertySubsidiary},
		},
		affiliations: []affiliationClaim{
			{datedClaim: datedClaim{statement: "P2", rank: "normal"}, property: wdPropertyParent, entityID: "Q3", name: "Other Holdings"},
		},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataOtherOwnerScore, assessment.score)
	assert.Equal(t, "conflicting", assessment.status)
	assert.NotContains(t, assessment.note, "also records this relationship as ended")
	assert.Contains(t, assessment.note, `also lists "Other Holdings" as a parent organization`)
	assert.Contains(t, assessment.note, "reviewed before treating the domain as in scope")
}

func TestWikidataPlugin_Run_ScoresUnreconciledEndedRelationshipAtTen(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = append(responses.claims,
		parentResult(
			"Q2", "P1", "Q1", "Acme Holdings",
			"2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true,
		),
	)

	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.False(t, recorder.hasLabelsOnlyRequest())
	assert.Equal(t, 6, recorder.requestCount())

	assessment := assessRelationship(entityEvidence{
		id:   "Q2",
		name: "Acme Widgets",
		relationships: []relationshipClaim{
			{datedClaim: datedClaim{statement: "S1", rank: "normal"}, property: wdPropertySubsidiary},
			{
				datedClaim: datedClaim{
					statement:  "P1",
					rank:       "normal",
					start:      time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC),
					end:        time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
					referenced: true,
				},
				property: wdPropertyParent,
			},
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
		parentResult(
			"Q2", "S1", "Q1", "Acme Holdings",
			"2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true,
		),
		parentResult(
			"Q2", "S2", "Q1", "Acme Holdings",
			"2024-01-01T00:00:00Z", "", true,
		),
	}

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 1)

	assert.Equal(t, wikidataBaseScore+wikidataReferenceScore, plugins.TotalConfidence(findings[0]))
	assert.Equal(t, "open_ended", findings[0].Data["relationship_status"])
	assert.NotContains(t, findings[0].Confidences[0].Justification, "also records this relationship as ended")
}

func TestWikidataPlugin_Run_ScoresHistoricalRelationshipsAtTen(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{
		websiteResult("Q2", "W1", "https://acmewidgets.com", false),
		parentResult(
			"Q2", "S1", "Q1", "Acme Holdings",
			"2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true,
		),
	}

	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.False(t, recorder.hasLabelsOnlyRequest())
	assert.Equal(t, 6, recorder.requestCount())

	assessment := assessRelationship(entityEvidence{
		id:   "Q2",
		name: "Acme Widgets",
		relationships: []relationshipClaim{
			{
				datedClaim: datedClaim{
					statement:  "S1",
					rank:       "normal",
					start:      time.Date(2010, time.January, 1, 0, 0, 0, 0, time.UTC),
					end:        time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC),
					referenced: true,
				},
				property: wdPropertyParent,
			},
		},
	}, "Q1", wikidataTestNow, nil)
	assert.Equal(t, wikidataEndedScore, assessment.score)
	assert.Equal(t, "ended", assessment.status)
	assert.Contains(t, assessment.note, "records this relationship as ended on January 2020")
}

func TestWikidataPlugin_Run_SuppressesFutureRelationships(t *testing.T) {
	responses := basicWikidataResponses()
	responses.claims = []map[string]any{
		websiteResult("Q2", "W1", "https://acmewidgets.com", false),
		parentResult(
			"Q2", "S1", "Q1", "Acme Holdings",
			"2027-01-01T00:00:00Z", "", true,
		),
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
	assert.Empty(t, findings)
}

func TestWikidataPlugin_Run_RejectsAmbiguousCompany(t *testing.T) {
	responses := basicWikidataResponses()
	responses.companies = append(responses.companies,
		companyResult("Q9", wikidataMatchLabel, "https://other.example"),
	)

	plugin, requestCount := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.Equal(t, 2, requestCount())
}

func TestWikidataPlugin_Run_UsesKnownDomainToResolveAmbiguity(t *testing.T) {
	responses := basicWikidataResponses()
	responses.companies = append(responses.companies,
		companyResult("Q9", wikidataMatchLabel, "https://other.example"),
	)

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{
		OrgName: "Acme Holdings",
		Domain:  "acme.example",
	})
	require.NoError(t, err)
	require.Len(t, findings, 1)
	assert.Equal(t, "Q1", findings[0].Data["target_wikidata_id"])
}

func TestWikidataPlugin_Run_CachesCompleteResults(t *testing.T) {
	plugin, requestCount := newWikidataPlugin(t, basicWikidataResponses())
	input := plugins.Input{OrgName: "Acme Holdings"}

	first, err := plugin.Run(context.Background(), input)
	require.NoError(t, err)
	second, err := plugin.Run(context.Background(), input)
	require.NoError(t, err)

	require.Len(t, first, 1)
	require.Len(t, second, 1)
	assert.Equal(t, first[0].Value, second[0].Value)
	assert.Equal(t, first[0].Confidences, second[0].Confidences)
	assert.Equal(t, first[0].Data["wikidata_id"], second[0].Data["wikidata_id"])
	assert.Equal(t, 6, requestCount())
}

func TestWikidataPlugin_Run_DeduplicatesDomainUsingStrongestEvidence(t *testing.T) {
	responses := basicWikidataResponses()
	responses.relationships = append(responses.relationships,
		relationshipResult("Q3", "Better Widgets", "S3", wdPropertySubsidiary, "", "", true),
		relationshipResult("Q3", "Better Widgets", "S4", wdPropertyParent, "", "", true),
	)
	responses.claims = append(responses.claims,
		websiteResult("Q3", "W3", "https://acmewidgets.com", true),
		subsidiaryResult("Q3", "S3", "", "", true),
		parentResult("Q3", "P3", "Q1", "Acme Holdings", "", "", true),
	)

	plugin, _ := newWikidataPlugin(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	require.Len(t, findings, 1)

	assert.Equal(t, "Q3", findings[0].Data["wikidata_id"])
	assert.Equal(t, wikidataMaxScore, plugins.TotalConfidence(findings[0]))
}

func TestCompanyNameVariants(t *testing.T) {
	assert.Equal(t,
		[]string{"ROCKWELL AUTOMATION Inc.", "ROCKWELL AUTOMATION", "Rockwell Automation"},
		companyNameVariants("  ROCKWELL  AUTOMATION Inc.  "),
	)
	assert.Equal(t,
		[]string{"COMPAGNIE FINANCIÈRE LAZARD FRÈRES", "Compagnie Financière Lazard Frères"},
		companyNameVariants("COMPAGNIE FINANCIÈRE LAZARD FRÈRES"),
	)
}

func TestSelectCompany(t *testing.T) {
	documents := map[string]entityDocument{
		"Q1": {
			ID:      "Q1",
			Aliases: map[string][]entityLabel{"en": {{Value: "Acme Holdings"}}},
			Claims: map[string][]entityStatement{
				wdPropertyOfficialWebsite: {{MainSnak: entitySnak{DataValue: entityDataValue{Value: json.RawMessage(`"https://acme.example"`)}}}},
			},
		},
		"Q2": {
			ID:     "Q2",
			Labels: map[string]entityLabel{"en": {Value: "Acme Holdings"}},
		},
	}
	variants := []string{"Acme Holdings"}

	assert.Equal(t,
		companyResolution{id: "Q1", matchKind: wikidataMatchAlias},
		selectCompany(documents, variants, "acme.example"),
	)
	assert.Equal(t,
		companyResolution{id: "Q2", matchKind: wikidataMatchLabel},
		selectCompany(documents, variants, ""),
	)
}

func TestDiscoveryQuery_RejectsInvalidEntityID(t *testing.T) {
	assert.Empty(t, discoveryQuery("Q1 } UNION { ?entity ?p ?o", wdPropertyParent))
	assert.Empty(t, discoveryQuery("Q1 } UNION { ?entity ?p ?o", wdPropertyOwner))
	assert.Empty(t, discoveryQuery("Q0", wdPropertyOwner))
	assert.Empty(t, discoveryQuery("P127", wdPropertyOwner))
	assert.Empty(t, discoveryQuery("Q248", "P999"))
	assert.NotEmpty(t, discoveryQuery("Q248", wdPropertySubsidiary))
	assert.NotEmpty(t, discoveryQuery("Q248", wdPropertyParent))
}

func TestDiscoveryQuery_OwnerQuery(t *testing.T) {
	query := discoveryQuery("Q138520595", wdPropertyOwner)
	require.NotEmpty(t, query)

	assert.Contains(t, query, "p:P127")
	assert.Contains(t, query, "wikibase:BestRank")
	assert.Contains(t, query, "ps:P127 wd:Q138520595")
	assert.Contains(t, query, "wdt:P856 ?website")
	assert.Contains(t, query, "FILTER(?entity != wd:Q138520595)")
	assert.Contains(t, query, "FILTER NOT EXISTS")
	assert.Contains(t, query, "pq:P582")
	assert.Contains(t, query, "FILTER(?end < NOW())")
	assert.Contains(t, query, "LIMIT 500")
}

func TestWikidataPlugin_DiscoverEntityIDs_StripsSelfLoops(t *testing.T) {
	tests := []struct {
		name      string
		responses wikidataTestResponses
		want      []string
	}{
		{
			name: "strips target alongside other entities",
			responses: wikidataTestResponses{
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q1")},
				parentDiscovery:     []map[string]any{discoveryResult("Q1"), discoveryResult("Q2")},
				ownerDiscovery:      []map[string]any{discoveryResult("Q1"), discoveryResult("Q3")},
			},
			want: []string{"Q2", "Q3"},
		},
		{
			name: "returns empty when only self-loop returned",
			responses: wikidataTestResponses{
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q1")},
				parentDiscovery:     []map[string]any{discoveryResult("Q1")},
				ownerDiscovery:      []map[string]any{discoveryResult("Q1")},
			},
			want: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, test.responses)
			ids, err := plugin.discoverEntityIDs(context.Background(), "Q1")
			require.NoError(t, err)
			assert.Equal(t, test.want, ids)
		})
	}
}

func TestWikidataPlugin_DiscoverEntityIDs_PartialSPARQLFailure(t *testing.T) {
	t.Run("1 of 3 queries failing preserves remaining results", func(t *testing.T) {
		plugin, recorder := newWikidataPluginWithRecorder(t, wikidataTestResponses{
			failSPARQL:      map[string]int{wdPropertySubsidiary: http.StatusBadRequest},
			parentDiscovery: []map[string]any{discoveryResult("Q2")},
			ownerDiscovery:  []map[string]any{discoveryResult("Q3")},
		})

		ids, err := plugin.discoverEntityIDs(context.Background(), "Q1")
		require.NoError(t, err)
		assert.Equal(t, []string{"Q2", "Q3"}, ids)
		assert.Len(t, recorder.recordedSPARQLQueries(), 3)
	})

	t.Run("2 of 3 queries failing still emits P127 owned finding", func(t *testing.T) {
		responses := ownedCandidateResponses(
			ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", true),
		)
		responses.failSPARQL = map[string]int{
			wdPropertySubsidiary: http.StatusBadRequest,
			wdPropertyParent:     http.StatusBadRequest,
		}

		plugin, recorder := newWikidataPluginWithRecorder(t, responses)
		findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, "ownedprop.example", findings[0].Value)
		assert.Equal(t, "owned", findings[0].Data["relationship_type"])
		assert.Len(t, recorder.recordedSPARQLQueries(), 3)
	})

	t.Run("all 3 queries failing returns error from discoverEntityIDs and nil findings from Run", func(t *testing.T) {
		responses := ownedCandidateResponses(
			ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
		)
		responses.failSPARQL = map[string]int{
			wdPropertySubsidiary: http.StatusBadRequest,
			wdPropertyParent:     http.StatusBadRequest,
			wdPropertyOwner:      http.StatusBadRequest,
		}

		plugin, _ := newWikidataPlugin(t, responses)
		ids, err := plugin.discoverEntityIDs(context.Background(), "Q1")
		assert.ErrorContains(t, err, "all relationship discovery queries failed")
		assert.Nil(t, ids)

		findings, runErr := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		assert.NoError(t, runErr)
		assert.Nil(t, findings)
	})
}

func TestBestRankStatements(t *testing.T) {
	tests := []struct {
		name       string
		statements []entityStatement
		wantIDs    []string
	}{
		{
			name: "returns all normal when no preferred exists",
			statements: []entityStatement{
				{ID: "S1", Rank: "normal"},
				{ID: "S2", Rank: ""},
			},
			wantIDs: []string{"S1", "S2"},
		},
		{
			name: "preferred supersedes normal",
			statements: []entityStatement{
				{ID: "S1", Rank: "normal"},
				{ID: "S2", Rank: "preferred"},
				{ID: "S3", Rank: "http://wikiba.se/ontology#PreferredRank"},
			},
			wantIDs: []string{"S2", "S3"},
		},
		{
			name: "excludes deprecated ranks in short and URI forms",
			statements: []entityStatement{
				{ID: "S1", Rank: "deprecated"},
				{ID: "S2", Rank: "http://wikiba.se/ontology#DeprecatedRank"},
				{ID: "S3", Rank: "normal"},
			},
			wantIDs: []string{"S3"},
		},
		{
			name: "only deprecated returns empty",
			statements: []entityStatement{
				{ID: "S1", Rank: "deprecated"},
			},
			wantIDs: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := bestRankStatements(test.statements)
			gotIDs := make([]string, 0, len(got))
			for _, stmt := range got {
				gotIDs = append(gotIDs, stmt.ID)
			}
			assert.Equal(t, test.wantIDs, gotIDs)
		})
	}
}

func TestWikidataPlugin_Run_PreferredRankSupersedesNormalAffiliations(t *testing.T) {
	tests := []struct {
		name        string
		claims      []map[string]any
		wantDomains []string
		wantType    string
	}{
		{
			name: "preferred P749 supersedes stale normal competing parent (ZeniMax scenario)",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://www.zenimax.com", false),
				withRank(parentResult("Q2", "P1", "Q1", "Acme Holdings", "", "", false), "preferred"),
				parentResult("Q2", "P2", "Q99", "Providence Equity Partners", "", "", false),
			},
			wantDomains: []string{"zenimax.com"},
			wantType:    "subsidiary",
		},
		{
			name: "preferred P127 supersedes stale normal competing owner (FXX scenario)",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://www.ownedbrand.example", false),
				withRank(ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false), "preferred"),
				ownerResult("Q2", "O2", "Q99", "Former Owner", "", "", false),
			},
			wantDomains: []string{"ownedbrand.example"},
			wantType:    "owned",
		},
		{
			name: "preferred P127 with 15 percent supersedes stale normal 100 percent (Seiyu Holdings scenario)",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://www.seiyu.example", false),
				withProportions(
					withRank(ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false), "preferred"),
					proportionValueSnak(t, "+0.15", wdUnitRatio),
				),
				withProportions(
					ownerResult("Q2", "O2", "Q1", "Acme Holdings", "", "", false),
					proportionValueSnak(t, "+1", wdUnitRatio),
				),
			},
			wantDomains: []string{},
		},
		{
			name: "preferred P127 with 100 percent supersedes stale normal 15 percent",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://www.majority.example", false),
				withProportions(
					withRank(ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false), "preferred"),
					proportionValueSnak(t, "+1", wdUnitRatio),
				),
				withProportions(
					ownerResult("Q2", "O2", "Q1", "Acme Holdings", "", "", false),
					proportionValueSnak(t, "+0.15", wdUnitRatio),
				),
			},
			wantDomains: []string{"majority.example"},
			wantType:    "owned",
		},
		{
			name: "preferred competing P127 owner suppresses normal target P127",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://www.divested.example", false),
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				withRank(ownerResult("Q2", "O2", "Q99", "New Owner", "", "", false), "preferred"),
			},
			wantDomains: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
				subsidiaryDiscovery: []map[string]any{},
				parentDiscovery:     []map[string]any{discoveryResult("Q2")},
				ownerDiscovery:      []map[string]any{discoveryResult("Q2")},
				claims:              test.claims,
			})

			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			assert.Equal(t, test.wantDomains, findingDomains(findings))
			if len(test.wantDomains) > 0 {
				assert.Equal(t, test.wantType, findings[0].Data["relationship_type"])
			}
		})
	}
}

func TestWikidataPlugin_Run_PreservesNormalWebsitesAndSubsidiariesWithPreferredRank(t *testing.T) {
	t.Run("P856 preserves preferred and normal regional websites while excluding deprecated", func(t *testing.T) {
		responses := basicWikidataResponses()
		responses.entityLabels = map[string]string{"Q2": "Sam's Club"}
		responses.claims = []map[string]any{
			subsidiaryResult("Q2", "S1", "", "", false),
			withRank(websiteResult("Q2", "W1", "https://www.samsclub.com", false), "preferred"),
			websiteResult("Q2", "W2", "https://www.sams.com.mx", false),
			websiteResult("Q2", "W3", "https://photo.samsclub.com", false),
			withRank(websiteResult("Q2", "W4", "https://deprecated.samsclub.example", false), "deprecated"),
		}

		plugin, _ := newWikidataPlugin(t, responses)
		findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		require.NoError(t, err)
		assert.Equal(t, []string{"photo.samsclub.com", "sams.com.mx", "samsclub.com"}, findingDomains(findings))
	})

	t.Run("P355 preserves preferred and normal subsidiaries while excluding deprecated", func(t *testing.T) {
		plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
			companies: []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
			subsidiaryDiscovery: []map[string]any{
				discoveryResult("Q2"),
				discoveryResult("Q3"),
				discoveryResult("Q4"),
			},
			parentDiscovery: []map[string]any{},
			ownerDiscovery:  []map[string]any{},
			entityLabels: map[string]string{
				"Q2": "Alpha Sub",
				"Q3": "Beta Sub",
				"Q4": "Deprecated Sub",
			},
			claims: []map[string]any{
				withRank(subsidiaryResult("Q2", "S1", "", "", false), "preferred"),
				websiteResult("Q2", "W1", "https://alpha.example", false),
				subsidiaryResult("Q3", "S2", "", "", false),
				websiteResult("Q3", "W2", "https://beta.example", false),
				withRank(subsidiaryResult("Q4", "S3", "", "", false), "deprecated"),
				websiteResult("Q4", "W3", "https://deprecated.example", false),
			},
		})

		findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		require.NoError(t, err)
		assert.Equal(t, []string{"alpha.example", "beta.example"}, findingDomains(findings))
	})
}

func TestWikidataPlugin_Run_DirectChildReconciliation(t *testing.T) {
	tests := []struct {
		name        string
		responses   wikidataTestResponses
		wantDomains []string
		wantTypes   map[string]string
	}{
		{
			name: "emits grandchild with P127 to target and P749 to verified direct subsidiary (Fox Corp / Disney scenario)",
			responses: wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://foxcorp.example")},
				subsidiaryDiscovery: []map[string]any{},
				parentDiscovery:     []map[string]any{discoveryResult("Q2")},
				ownerDiscovery:      []map[string]any{discoveryResult("Q3")},
				entityLabels: map[string]string{
					"Q1": "Acme Holdings",
					"Q2": "Fox Broadcasting",
					"Q3": "Fox News",
				},
				claims: []map[string]any{
					parentResult("Q2", "P1", "Q1", "Acme Holdings", "", "", false),
					websiteResult("Q2", "W1", "https://fox.example", false),
					ownerResult("Q3", "O1", "Q1", "Acme Holdings", "", "", false),
					parentResult("Q3", "P2", "Q2", "Fox Broadcasting", "", "", false),
					websiteResult("Q3", "W2", "https://www.foxnews.example", false),
				},
			},
			wantDomains: []string{"fox.example", "foxnews.example"},
			wantTypes: map[string]string{
				"fox.example":     "subsidiary",
				"foxnews.example": "owned",
			},
		},
		{
			name: "emits direct subsidiary with competing P127 pointing to verified direct subsidiary (Walmart Chile / Lider scenario)",
			responses: wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://walmart.example")},
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q2"), discoveryResult("Q3")},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{},
				entityLabels: map[string]string{
					"Q2": "Walmart Chile",
					"Q3": "Lider",
				},
				claims: []map[string]any{
					subsidiaryResult("Q2", "S1", "", "", false),
					websiteResult("Q2", "W1", "https://walmartchile.example", false),
					subsidiaryResult("Q3", "S2", "", "", false),
					ownerResult("Q3", "O1", "Q2", "Walmart Chile", "", "", false),
					websiteResult("Q3", "W2", "https://lider.example", false),
				},
			},
			wantDomains: []string{"lider.example", "walmartchile.example"},
			wantTypes: map[string]string{
				"walmartchile.example": "subsidiary",
				"lider.example":        "subsidiary",
			},
		},
		{
			name: "suppresses grandchild when intermediate parent is a conflicting joint venture (ESPN LLC scenario)",
			responses: wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://disney.example")},
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q2")},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{discoveryResult("Q3")},
				entityLabels: map[string]string{
					"Q2": "ESPN, LLC",
					"Q3": "ESPN+",
				},
				claims: []map[string]any{
					subsidiaryResult("Q2", "S1", "", "", false),
					parentResult("Q2", "P1", "Q99", "Hearst", "", "", false),
					websiteResult("Q2", "W1", "https://espn.example", false),
					ownerResult("Q3", "O1", "Q1", "Acme Holdings", "", "", false),
					parentResult("Q3", "P2", "Q2", "ESPN, LLC", "", "", false),
					websiteResult("Q3", "W2", "https://espnplus.example", false),
				},
			},
			wantDomains: []string{},
		},
		{
			name: "enforces strict 1-level boundary by suppressing 2nd-level great-grandchild",
			responses: wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q2"), discoveryResult("Q3")},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{discoveryResult("Q4")},
				entityLabels: map[string]string{
					"Q2": "Direct Child",
					"Q3": "First Grandchild",
					"Q4": "Second Level Great-Grandchild",
				},
				claims: []map[string]any{
					subsidiaryResult("Q2", "S1", "", "", false),
					websiteResult("Q2", "W1", "https://child.example", false),
					subsidiaryResult("Q3", "S2", "", "", false),
					parentResult("Q3", "P2", "Q2", "Direct Child", "", "", false),
					websiteResult("Q3", "W2", "https://grandchild.example", false),
					ownerResult("Q4", "O1", "Q1", "Acme Holdings", "", "", false),
					parentResult("Q4", "P3", "Q3", "First Grandchild", "", "", false),
					websiteResult("Q4", "W3", "https://greatgrandchild.example", false),
				},
			},
			wantDomains: []string{"child.example", "grandchild.example"},
		},
		{
			name: "does not treat P127-only entity as a verified direct subsidiary",
			responses: wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
				subsidiaryDiscovery: []map[string]any{},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{discoveryResult("Q2"), discoveryResult("Q3")},
				entityLabels: map[string]string{
					"Q2": "Owned Brand",
					"Q3": "Sub-Brand",
				},
				claims: []map[string]any{
					ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
					websiteResult("Q2", "W1", "https://ownedbrand.example", false),
					ownerResult("Q3", "O2", "Q1", "Acme Holdings", "", "", false),
					parentResult("Q3", "P1", "Q2", "Owned Brand", "", "", false),
					websiteResult("Q3", "W2", "https://subbrand.example", false),
				},
			},
			wantDomains: []string{"ownedbrand.example"},
			wantTypes:   map[string]string{"ownedbrand.example": "owned"},
		},
		{
			name: "suppresses grandchild when intermediate subsidiary has unreconciled ended P127",
			responses: wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q2")},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{discoveryResult("Q3")},
				entityLabels: map[string]string{
					"Q2": "Conflicting Intermediate Sub",
					"Q3": "Grandchild Property",
				},
				claims: []map[string]any{
					subsidiaryResult("Q2", "S1", "", "", false),
					ownerResult("Q2", "O1", "Q1", "Acme Holdings", "2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", false),
					websiteResult("Q2", "W1", "https://conflicting-sub.example", false),
					ownerResult("Q3", "O2", "Q1", "Acme Holdings", "", "", false),
					parentResult("Q3", "P1", "Q2", "Conflicting Intermediate Sub", "", "", false),
					websiteResult("Q3", "W2", "https://grandchild-prop.example", false),
				},
			},
			wantDomains: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, test.responses)
			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			assert.Equal(t, test.wantDomains, findingDomains(findings))
			for _, finding := range findings {
				if wantType, ok := test.wantTypes[finding.Value]; ok {
					assert.Equal(t, wantType, finding.Data["relationship_type"])
				}
			}
		})
	}
}

func TestWikidataPlugin_Run_SkipsExtraLabelFetchesForConflictingExternalOwners(t *testing.T) {
	responses := ownedCandidateResponses(
		ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", true),
		ownerResult("Q2", "O2", "Q888", "External Co-Owner", "", "", true),
		parentResult("Q2", "P1", "Q999", "External Parent", "", "", true),
	)

	plugin, recorder := newWikidataPluginWithRecorder(t, responses)
	findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
	require.NoError(t, err)
	assert.Empty(t, findings)
	assert.False(t, recorder.hasLabelsOnlyRequest())
	assert.Equal(t, []string{"labels|aliases|claims", "labels|claims"}, recorder.recordedEntityProps())
	assert.Equal(t, 6, recorder.requestCount())
}

func TestStatementQualifierProportion(t *testing.T) {
	statementWith := func(snaks ...entitySnak) entityStatement {
		return entityStatement{
			Qualifiers: map[string][]entitySnak{wdPropertyProportion: snaks},
		}
	}

	tests := []struct {
		name      string
		statement entityStatement
		want      proportionClaim
	}{
		{
			name:      "absent qualifier",
			statement: entityStatement{},
			want:      proportionClaim{},
		},
		{
			name:      "ratio 0.49",
			statement: statementWith(proportionValueSnak(t, "+0.49", wdUnitRatio)),
			want:      proportionClaim{present: true, valid: true, ratio: 0.49},
		},
		{
			name:      "ratio 0.50",
			statement: statementWith(proportionValueSnak(t, "+0.50", wdUnitRatio)),
			want:      proportionClaim{present: true, valid: true, ratio: 0.50},
		},
		{
			name:      "ratio 1 without plus sign",
			statement: statementWith(proportionValueSnak(t, "1", wdUnitRatio)),
			want:      proportionClaim{present: true, valid: true, ratio: 1.0},
		},
		{
			name:      "scale-corrupted ratio 5.6 (Carrefour Brazil anomaly)",
			statement: statementWith(proportionValueSnak(t, "+5.6", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "scale-corrupted ratio 12.54 (Ruangguru anomaly)",
			statement: statementWith(proportionValueSnak(t, "+12.54", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "percent 49.9",
			statement: statementWith(proportionValueSnak(t, "+49.9", wdUnitPercent)),
			want:      proportionClaim{present: true, valid: true, ratio: 0.499},
		},
		{
			name:      "percent 50",
			statement: statementWith(proportionValueSnak(t, "+50", wdUnitPercent)),
			want:      proportionClaim{present: true, valid: true, ratio: 0.50},
		},
		{
			name:      "percent 100",
			statement: statementWith(proportionValueSnak(t, "+100", wdUnitPercent)),
			want:      proportionClaim{present: true, valid: true, ratio: 1.0},
		},
		{
			name:      "percent 101 out of range",
			statement: statementWith(proportionValueSnak(t, "+101", wdUnitPercent)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "zero amount",
			statement: statementWith(proportionValueSnak(t, "0", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "negative amount",
			statement: statementWith(proportionValueSnak(t, "-0.5", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "double plus sign malformed amount",
			statement: statementWith(proportionValueSnak(t, "++0.50", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "NaN amount",
			statement: statementWith(proportionValueSnak(t, "NaN", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "Inf amount",
			statement: statementWith(proportionValueSnak(t, "+Inf", wdUnitRatio)),
			want:      proportionClaim{present: true},
		},
		{
			name:      "somevalue snaktype (DFKI anomaly)",
			statement: statementWith(entitySnak{SnakType: "somevalue"}),
			want:      proportionClaim{present: true},
		},
		{
			name:      "novalue snaktype",
			statement: statementWith(entitySnak{SnakType: "novalue"}),
			want:      proportionClaim{present: true},
		},
		{
			name:      "unknown unit URI",
			statement: statementWith(proportionValueSnak(t, "+0.75", "http://www.wikidata.org/entity/Q999")),
			want:      proportionClaim{present: true},
		},
		{
			name: "multiple qualifiers fail closed",
			statement: statementWith(
				proportionValueSnak(t, "+0.80", wdUnitRatio),
				proportionValueSnak(t, "+0.90", wdUnitRatio),
			),
			want: proportionClaim{present: true},
		},
		{
			name:      "malformed JSON datavalue fails closed",
			statement: statementWith(entitySnak{SnakType: "value", DataValue: entityDataValue{Value: json.RawMessage(`"not-an-object"`)}}),
			want:      proportionClaim{present: true},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := statementQualifierProportion(test.statement)
			assert.Equal(t, test.want.present, got.present)
			assert.Equal(t, test.want.valid, got.valid)
			assert.InDelta(t, test.want.ratio, got.ratio, 1e-9)
		})
	}
}

func TestWikidataPlugin_Run_OwnershipProportionFiltering(t *testing.T) {
	tests := []struct {
		name        string
		ownerClaim  map[string]any
		extraClaims []map[string]any
		wantEmitted bool
	}{
		{
			name:        "absent P1107 is allowed",
			ownerClaim:  ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
			wantEmitted: true,
		},
		{
			name: "ratio 0.49 is suppressed",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				proportionValueSnak(t, "+0.49", wdUnitRatio),
			),
			wantEmitted: false,
		},
		{
			name: "ratio 0.50 is allowed",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				proportionValueSnak(t, "+0.50", wdUnitRatio),
			),
			wantEmitted: true,
		},
		{
			name: "scale-corrupted ratio +5.6 is suppressed",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				proportionValueSnak(t, "+5.6", wdUnitRatio),
			),
			wantEmitted: false,
		},
		{
			name: "percent +49.9 is suppressed",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				proportionValueSnak(t, "+49.9", wdUnitPercent),
			),
			wantEmitted: false,
		},
		{
			name: "percent +50 is allowed",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				proportionValueSnak(t, "+50", wdUnitPercent),
			),
			wantEmitted: true,
		},
		{
			name: "somevalue snaktype is suppressed",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				entitySnak{SnakType: "somevalue"},
			),
			wantEmitted: false,
		},
		{
			name:       "multiple usable P127 statements where one is minority are suppressed",
			ownerClaim: withProportions(ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false), proportionValueSnak(t, "+1", wdUnitRatio)),
			extraClaims: []map[string]any{
				withProportions(ownerResult("Q2", "O2", "Q1", "Acme Holdings", "", "", false), proportionValueSnak(t, "+0.40", wdUnitRatio)),
			},
			wantEmitted: false,
		},
		{
			name: "minority P127 does not suppress entity that also has P355 subsidiary claim",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				proportionValueSnak(t, "+0.25", wdUnitRatio),
			),
			extraClaims: []map[string]any{
				subsidiaryResult("Q2", "S1", "", "", false),
			},
			wantEmitted: true,
		},
		{
			name: "ended minority P127 does not suppress reacquired majority P127",
			ownerClaim: withProportions(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "2024-01-01T00:00:00Z", "", false),
				proportionValueSnak(t, "+1", wdUnitRatio),
			),
			extraClaims: []map[string]any{
				withProportions(
					ownerResult("Q2", "O2", "Q1", "Acme Holdings", "2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", false),
					proportionValueSnak(t, "+0.20", wdUnitRatio),
				),
			},
			wantEmitted: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, ownedCandidateResponses(test.ownerClaim, test.extraClaims...))
			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			if test.wantEmitted {
				require.Len(t, findings, 1)
				assert.Equal(t, "ownedprop.example", findings[0].Value)
			} else {
				assert.Empty(t, findings)
			}
		})
	}
}

func TestWikidataPlugin_Run_SuppressesNonCurrentOwnedRelationships(t *testing.T) {
	tests := []struct {
		name        string
		ownerClaim  map[string]any
		wantEmitted bool
		wantStatus  string
	}{
		{
			name:        "suppresses ended P127-only relationship",
			ownerClaim:  ownerResult("Q2", "O1", "Q1", "Acme Holdings", "2010-01-01T00:00:00Z", "2020-01-01T00:00:00Z", true),
			wantEmitted: false,
		},
		{
			name:        "suppresses future P127-only relationship",
			ownerClaim:  ownerResult("Q2", "O1", "Q1", "Acme Holdings", "2027-01-01T00:00:00Z", "", true),
			wantEmitted: false,
		},
		{
			name:        "suppresses deprecated P127-only relationship",
			ownerClaim:  withRank(ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", true), "deprecated"),
			wantEmitted: false,
		},
		{
			name:        "emits active P127-only relationship with future end date",
			ownerClaim:  ownerResult("Q2", "O1", "Q1", "Acme Holdings", "2020-01-01T00:00:00Z", "2027-01-01T00:00:00Z", false),
			wantEmitted: true,
			wantStatus:  "active",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, ownedCandidateResponses(test.ownerClaim))
			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			if !test.wantEmitted {
				assert.Empty(t, findings)
				return
			}
			require.Len(t, findings, 1)
			assert.Equal(t, "ownedprop.example", findings[0].Value)
			assert.Equal(t, "owned", findings[0].Data["relationship_type"])
			assert.Equal(t, test.wantStatus, findings[0].Data["relationship_status"])
			assert.Equal(t, wikidataOwnedBaseScore, plugins.TotalConfidence(findings[0]))
			assert.Contains(t, findings[0].Confidences[0].Justification, "dates the relationship through January 2027")
		})
	}
}

func TestWikidataPlugin_Run_BatchesEntityFetchesAt25(t *testing.T) {
	const candidateCount = 26

	ownerDiscovery := make([]map[string]any, 0, candidateCount)
	claims := make([]map[string]any, 0, candidateCount*2)
	entityLabels := make(map[string]string, candidateCount)
	candidateIDs := make([]string, 0, candidateCount)

	for i := range candidateCount {
		entityID := fmt.Sprintf("Q%d", 100+i)
		candidateIDs = append(candidateIDs, entityID)
		entityLabels[entityID] = fmt.Sprintf("Owned Property %02d", i)
		ownerDiscovery = append(ownerDiscovery, discoveryResult(entityID))
		claims = append(claims,
			ownerResult(entityID, fmt.Sprintf("O%d", i), "Q1", "Acme Holdings", "", "", false),
			websiteResult(entityID, fmt.Sprintf("W%d", i), fmt.Sprintf("https://prop%02d.example", i), false),
		)
	}

	t.Run("Run batches target plus 26 candidates into 25 and 2", func(t *testing.T) {
		plugin, recorder := newWikidataPluginWithRecorder(t, wikidataTestResponses{
			companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
			subsidiaryDiscovery: []map[string]any{},
			parentDiscovery:     []map[string]any{},
			ownerDiscovery:      ownerDiscovery,
			entityLabels:        entityLabels,
			claims:              claims,
		})

		findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
		require.NoError(t, err)
		assert.Len(t, findings, candidateCount)

		evidenceBatches := recorder.batchesForProps("labels|claims")
		require.Len(t, evidenceBatches, 2)
		assert.Len(t, evidenceBatches[0], wikidataBatchSize)
		assert.Len(t, evidenceBatches[1], 2)
	})

	t.Run("fetchEntities splits 26 entity IDs into 25 and 1", func(t *testing.T) {
		plugin, recorder := newWikidataPluginWithRecorder(t, wikidataTestResponses{
			entityLabels: entityLabels,
			claims:       claims,
		})

		documents, err := plugin.fetchEntities(context.Background(), candidateIDs, "labels|claims")
		require.NoError(t, err)
		assert.Len(t, documents, candidateCount)

		batches := recorder.batchesForProps("labels|claims")
		require.Len(t, batches, 2)
		assert.Len(t, batches[0], wikidataBatchSize)
		assert.Len(t, batches[1], 1)
	})
}

func TestWikidataPlugin_Run_InstanceTypeFiltering(t *testing.T) {
	tests := []struct {
		name        string
		extraClaims []map[string]any
		wantEmitted bool
	}{
		{name: "suppresses top-level domain Q14296", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q14296")}, wantEmitted: false},
		{name: "suppresses generic TLD Q29469", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q29469")}, wantEmitted: false},
		{name: "suppresses patent Q253623", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q253623")}, wantEmitted: false},
		{name: "suppresses US patent Q43305660", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q43305660")}, wantEmitted: false},
		{name: "suppresses shopping center Q11315", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q11315")}, wantEmitted: false},
		{name: "suppresses destroyed building Q19860854", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q19860854")}, wantEmitted: false},
		{name: "suppresses building Q41176", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q41176")}, wantEmitted: false},
		{name: "suppresses office building Q1021645", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q1021645")}, wantEmitted: false},
		{name: "suppresses building complex Q1497364", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q1497364")}, wantEmitted: false},
		{name: "suppresses multi-story urban building Q11755959", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q11755959")}, wantEmitted: false},
		{name: "allows genealogy website Q33270324", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q33270324")}, wantEmitted: true},
		{name: "allows DNA database Q16335141", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q16335141")}, wantEmitted: true},
		{name: "allows business Q4830453", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q4830453")}, wantEmitted: true},
		{name: "allows newspaper Q11032", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q11032")}, wantEmitted: true},
		{name: "allows television station Q1616075", extraClaims: []map[string]any{instanceOfResult("Q2", "I1", "Q1616075")}, wantEmitted: true},
		{
			name:        "deprecated excluded P31 does not suppress P127-only entity",
			extraClaims: []map[string]any{withRank(instanceOfResult("Q2", "I1", "Q41176"), "deprecated")},
			wantEmitted: true,
		},
		{
			name: "excluded P31 does not suppress P355 subsidiary",
			extraClaims: []map[string]any{
				instanceOfResult("Q2", "I1", "Q11315"),
				subsidiaryResult("Q2", "S1", "", "", false),
			},
			wantEmitted: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, ownedCandidateResponses(
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
				test.extraClaims...,
			))
			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			if test.wantEmitted {
				require.Len(t, findings, 1)
				assert.Equal(t, "ownedprop.example", findings[0].Value)
			} else {
				assert.Empty(t, findings)
			}
		})
	}
}

func TestIsExcludedOwnedHost(t *testing.T) {
	tests := []struct {
		name     string
		domain   string
		expected bool
	}{
		{name: "hdl.loc.gov exact host", domain: "hdl.loc.gov", expected: true},
		{name: "library.pressdisplay.com exact host", domain: "library.pressdisplay.com", expected: true},
		{name: "web.archive.org exact host", domain: "web.archive.org", expected: true},
		{name: "play.google.com exact host", domain: "play.google.com", expected: true},
		{name: "apps.apple.com exact host", domain: "apps.apple.com", expected: true},
		{name: "github.com root domain", domain: "github.com", expected: true},
		{name: "subdomain of github.com", domain: "org.github.com", expected: true},
		{name: "blogspot.com private PSL subdomain", domain: "googleprojectzero.blogspot.com", expected: true},
		{name: "youtube.com with www prefix", domain: "www.youtube.com", expected: true},
		{name: "allow lookalike suffix notgithub.com", domain: "notgithub.com", expected: false},
		{name: "allow lookalike myarchive.org", domain: "myarchive.org", expected: false},
		{name: "allow regular domain gedmatch.com", domain: "gedmatch.com", expected: false},
		{name: "empty domain", domain: "", expected: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, isExcludedOwnedHost(test.domain))
		})
	}
}

func TestWikidataPlugin_Run_OwnedWebsiteFiltering(t *testing.T) {
	t.Run("skips target active P856 eTLD+1 subdomains on P127-only but not on P355 subsidiaries", func(t *testing.T) {
		endedTargetSite := websiteResult("Q1", "W_OLD", "https://oldbrand.example", false)
		endedTargetSite["end"] = wikidataLiteral("2020-01-01T00:00:00Z")

		plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
			companies: []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://www.microsoft.com")},
			subsidiaryDiscovery: []map[string]any{
				discoveryResult("Q3"),
			},
			parentDiscovery: []map[string]any{},
			ownerDiscovery: []map[string]any{
				discoveryResult("Q2"),
				discoveryResult("Q4"),
			},
			entityLabels: map[string]string{
				"Q1": "Microsoft",
				"Q2": "Microsoft Learn",
				"Q3": "Azure Subsidiary",
				"Q4": "BBC Owned Brand",
			},
			claims: []map[string]any{
				websiteResult("Q1", "W_BBC", "https://www.bbc.co.uk", false),
				endedTargetSite,
				ownerResult("Q2", "O1", "Q1", "Microsoft", "", "", false),
				websiteResult("Q2", "W1", "https://learn.microsoft.com", false),
				websiteResult("Q2", "W2", "https://www.xbox.example", false),
				websiteResult("Q2", "W3", "https://sub.oldbrand.example", false),
				subsidiaryResult("Q3", "S1", "", "", false),
				websiteResult("Q3", "W4", "https://azure.microsoft.com", false),
				ownerResult("Q4", "O2", "Q1", "Microsoft", "", "", false),
				websiteResult("Q4", "W5", "https://news.bbc.co.uk", false),
				websiteResult("Q4", "W6", "https://independent.co.uk", false),
			},
		})

		findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Microsoft"})
		require.NoError(t, err)
		assert.Equal(t,
			[]string{"azure.microsoft.com", "independent.co.uk", "sub.oldbrand.example", "xbox.example"},
			findingDomains(findings),
		)
	})

	t.Run("skips excluded third-party platform hosts on P127-only but allows them on P355 subsidiaries", func(t *testing.T) {
		excludedURLs := []string{
			"https://hdl.loc.gov/loc.ndnp/example",
			"https://library.pressdisplay.com/example",
			"https://web.archive.org/web/2020/example.com",
			"https://play.google.com/store/apps/details?id=com.example",
			"https://apps.apple.com/us/app/example/id123",
			"https://github.com/acme/project",
			"https://googleprojectzero.blogspot.com/",
		}

		claims := []map[string]any{
			ownerResult("Q2", "O1", "Q1", "Microsoft", "", "", false),
			subsidiaryResult("Q3", "S1", "", "", false),
			websiteResult("Q3", "W_GH", "https://github.com", false),
		}
		for i, rawURL := range excludedURLs {
			claims = append(claims, websiteResult("Q2", fmt.Sprintf("W_EX_%d", i), rawURL, false))
		}

		plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
			companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://www.microsoft.com")},
			subsidiaryDiscovery: []map[string]any{discoveryResult("Q3")},
			parentDiscovery:     []map[string]any{},
			ownerDiscovery:      []map[string]any{discoveryResult("Q2")},
			entityLabels: map[string]string{
				"Q1": "Microsoft",
				"Q2": "Hosted Project",
				"Q3": "GitHub",
			},
			claims: claims,
		})

		findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Microsoft"})
		require.NoError(t, err)
		require.Len(t, findings, 1)
		assert.Equal(t, "github.com", findings[0].Value)
		assert.Equal(t, "Q3", findings[0].Data["wikidata_id"])
		assert.Equal(t, "subsidiary", findings[0].Data["relationship_type"])
	})
}

func TestWikidataPlugin_Run_SubsidiaryTakesPrecedenceOverOwnedOnSameDomain(t *testing.T) {
	tests := []struct {
		name         string
		subsidiaryID string
		ownedID      string
	}{
		{
			name:         "owned (Q2, score 45) processed before subsidiary (Q9, score 40)",
			subsidiaryID: "Q9",
			ownedID:      "Q2",
		},
		{
			name:         "subsidiary (Q2, score 40) processed before owned (Q9, score 45)",
			subsidiaryID: "Q2",
			ownedID:      "Q9",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
				subsidiaryDiscovery: []map[string]any{discoveryResult(test.subsidiaryID)},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{discoveryResult(test.ownedID)},
				entityLabels: map[string]string{
					test.ownedID:      "Referenced Owned Property",
					test.subsidiaryID: "Unreferenced Subsidiary",
				},
				claims: []map[string]any{
					ownerResult(test.ownedID, "O1", "Q1", "Acme Holdings", "", "", true),
					websiteResult(test.ownedID, "W1", "https://shared.example", true),
					subsidiaryResult(test.subsidiaryID, "S1", "", "", false),
					websiteResult(test.subsidiaryID, "W2", "https://shared.example", false),
				},
			})

			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			require.Len(t, findings, 1)

			assert.Equal(t, "shared.example", findings[0].Value)
			assert.Equal(t, test.subsidiaryID, findings[0].Data["wikidata_id"])
			assert.Equal(t, "subsidiary", findings[0].Data["relationship_type"])
			assert.Equal(t, wikidataBaseScore, plugins.TotalConfidence(findings[0]))
		})
	}
}

func TestWikidataPlugin_Run_OwnedPropertyVerogenGEDmatch(t *testing.T) {
	plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
		companies:           []map[string]any{companyResult("Q138520595", wikidataMatchLabel, "https://verogen.example")},
		subsidiaryDiscovery: []map[string]any{},
		parentDiscovery:     []map[string]any{},
		ownerDiscovery:      []map[string]any{discoveryResult("Q53953540")},
		entityLabels: map[string]string{
			"Q138520595": "Verogen, Inc.",
			"Q53953540":  "GEDmatch",
		},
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
	assert.Equal(t, plugins.FindingDomain, finding.Type)
	assert.Equal(t, "gedmatch.com", finding.Value)
	assert.Equal(t, 45, plugins.TotalConfidence(finding))
	assert.True(t, plugins.NeedsReview(finding))
	assert.Equal(t, "owned", finding.Data["relationship_type"])
	assert.Equal(t, "GEDmatch", finding.Data["subsidiary"])
	assert.Equal(t, "Q138520595", finding.Data["target_wikidata_id"])
	assert.Equal(t, "Q53953540", finding.Data["wikidata_id"])
	assert.Equal(t, "open_ended", finding.Data["relationship_status"])
	assert.Equal(t, []string{"owned by (P127)"}, finding.Data["relationship_properties"])
	require.Len(t, finding.Confidences, 1)
	assert.True(t,
		strings.HasPrefix(
			finding.Confidences[0].Justification,
			`Wikidata lists "GEDmatch" as owned by "Verogen, Inc." and lists "https://www.gedmatch.com/" as its official website (owned by (P127); Wikidata items Q138520595 and Q53953540).`,
		),
		"unexpected justification: %s",
		finding.Confidences[0].Justification,
	)
	assert.Contains(t, finding.Confidences[0].Justification, "Wikidata does not provide an end date for the relationship.")
	assert.Contains(t, finding.Confidences[0].Justification, "source references for both")
}

func TestWikidataPlugin_Run_OwnedPropertyScoringAndMixedSubsidiary(t *testing.T) {
	tests := []struct {
		name           string
		claims         []map[string]any
		wantScore      int
		wantType       string
		wantProps      []string
		wantContains   []string
		wantNotContain []string
	}{
		{
			name: "unreferenced P127-only scores 35",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://ownedprop.example", false),
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
			},
			wantScore:      wikidataOwnedBaseScore,
			wantType:       "owned",
			wantProps:      []string{"owned by (P127)"},
			wantContains:   []string{"as owned by"},
			wantNotContain: []string{"as a subsidiary of", "source reference"},
		},
		{
			name: "single-side referenced P127-only scores 40",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://ownedprop.example", false),
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", true),
			},
			wantScore:    wikidataOwnedBaseScore + wikidataReferenceScore,
			wantType:     "owned",
			wantProps:    []string{"owned by (P127)"},
			wantContains: []string{"as owned by", "source reference for part of this information"},
		},
		{
			name: "mixed P355 and P127 unreferenced uses subsidiary wording and base score 40 without reciprocal bonus",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://ownedprop.example", false),
				subsidiaryResult("Q2", "S1", "", "", false),
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", false),
			},
			wantScore:      wikidataBaseScore,
			wantType:       "subsidiary",
			wantProps:      []string{"owned by (P127)", "subsidiary (P355)"},
			wantContains:   []string{"as a subsidiary of", "owned by (P127)", "subsidiary (P355)"},
			wantNotContain: []string{"as owned by", "both organizations' Wikidata records"},
		},
		{
			name: "mixed P355, P749, and P127 referenced scores max 60 with subsidiary wording",
			claims: []map[string]any{
				websiteResult("Q2", "W1", "https://ownedprop.example", true),
				subsidiaryResult("Q2", "S1", "", "", true),
				parentResult("Q2", "P1", "Q1", "Acme Holdings", "", "", true),
				ownerResult("Q2", "O1", "Q1", "Acme Holdings", "", "", true),
			},
			wantScore:      wikidataMaxScore,
			wantType:       "subsidiary",
			wantProps:      []string{"owned by (P127)", "parent organization (P749)", "subsidiary (P355)"},
			wantContains:   []string{"as a subsidiary of", "both organizations' Wikidata records", "source references for both"},
			wantNotContain: []string{"as owned by"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plugin, _ := newWikidataPlugin(t, wikidataTestResponses{
				companies:           []map[string]any{companyResult("Q1", wikidataMatchLabel, "https://acme.example")},
				subsidiaryDiscovery: []map[string]any{discoveryResult("Q2")},
				parentDiscovery:     []map[string]any{},
				ownerDiscovery:      []map[string]any{discoveryResult("Q2")},
				claims:              test.claims,
			})

			findings, err := plugin.Run(context.Background(), plugins.Input{OrgName: "Acme Holdings"})
			require.NoError(t, err)
			require.Len(t, findings, 1)

			finding := findings[0]
			assert.Equal(t, test.wantScore, plugins.TotalConfidence(finding))
			assert.True(t, plugins.NeedsReview(finding))
			assert.Equal(t, test.wantType, finding.Data["relationship_type"])
			assert.Equal(t, test.wantProps, finding.Data["relationship_properties"])
			require.Len(t, finding.Confidences, 1)
			justification := finding.Confidences[0].Justification
			for _, fragment := range test.wantContains {
				assert.Contains(t, justification, fragment)
			}
			for _, fragment := range test.wantNotContain {
				assert.NotContains(t, justification, fragment)
			}
		})
	}
}

func TestClassifyClaim(t *testing.T) {
	tests := []struct {
		name     string
		claim    datedClaim
		expected claimState
	}{
		{
			name:     "open ended",
			claim:    datedClaim{},
			expected: claimOpenEnded,
		},
		{
			name:     "active until future end",
			claim:    datedClaim{end: time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)},
			expected: claimActive,
		},
		{
			name:     "future start",
			claim:    datedClaim{start: time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)},
			expected: claimFuture,
		},
		{
			name:     "past end",
			claim:    datedClaim{end: time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC)},
			expected: claimEnded,
		},
		{
			name:     "deprecated",
			claim:    datedClaim{rank: "http://wikiba.se/ontology#DeprecatedRank"},
			expected: claimDeprecated,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, classifyClaim(test.claim, wikidataTestNow))
		})
	}
}

func TestParseWikidataTime(t *testing.T) {
	assert.Equal(t,
		time.Date(2018, time.August, 1, 0, 0, 0, 0, time.UTC),
		parseWikidataTime("+2018-08-00T00:00:00Z"),
	)
	assert.True(t, parseWikidataTime("unknown").IsZero())
}

func TestExtractDomainFromURL(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		expected string
	}{
		{name: "normalizes host", url: "https://WWW.Example.COM:443/path", expected: "example.com"},
		{name: "accepts GEDmatch with uppercase www and trailing slash", url: "https://WWW.GEDmatch.com/", expected: "gedmatch.com"},
		{name: "accepts plain https domain", url: "https://acme.example", expected: "acme.example"},
		{name: "accepts http scheme", url: "http://sub.acme.example/path", expected: "sub.acme.example"},
		{name: "accepts punycode domain", url: "https://xn--nxasmq6b.com", expected: "xn--nxasmq6b.com"},
		{name: "accepts punycode TLD", url: "https://example.xn--p1ai", expected: "example.xn--p1ai"},
		{name: "strips trailing root dot", url: "https://acme.example./", expected: "acme.example"},
		{name: "rejects bare text", url: "example.com", expected: ""},
		{name: "rejects localhost", url: "https://localhost", expected: ""},
		{name: "rejects ftp scheme", url: "ftp://files.acme.example", expected: ""},
		{name: "rejects mailto scheme", url: "mailto:info@acme.example", expected: ""},
		{name: "rejects javascript scheme", url: "javascript:alert(1)", expected: ""},
		{name: "rejects IPv4 literal", url: "http://127.0.0.1", expected: ""},
		{name: "rejects hex-encoded IPv4 literal", url: "http://0x7f.0x0.0x0.0x1", expected: ""},
		{name: "rejects IPv6 literal", url: "https://[::1]", expected: ""},
		{name: "rejects non-ASCII hostname", url: "https://φ.google.com/", expected: ""},
		{name: "rejects empty label", url: "https://foo..bar.com", expected: ""},
		{name: "rejects numeric-only TLD", url: "https://foo.123", expected: ""},
		{name: "rejects single-letter TLD", url: "https://foo.a", expected: ""},
		{name: "rejects alphanumeric non-punycode TLD", url: "https://foo.1a", expected: ""},
		{name: "rejects hyphenated non-punycode TLD", url: "https://foo.a-b", expected: ""},
		{name: "rejects empty punycode TLD prefix", url: "https://foo.xn--", expected: ""},
		{name: "rejects leading hyphen label", url: "https://-bad.example.com", expected: ""},
		{name: "rejects trailing hyphen label", url: "https://bad-.example.com", expected: ""},
		{name: "rejects overlong label", url: "https://" + strings.Repeat("a", 64) + ".com", expected: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, extractDomainFromURL(test.url))
		})
	}
}
