package domains

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/praetorian-inc/pius/pkg/lib/strutil"
	whoisdata "github.com/praetorian-inc/pius/pkg/whois/data"
	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

func companyNameVariants(orgName string) []string {
	orgName = strings.Join(strings.Fields(orgName), " ")
	variants := []string{orgName}

	titled := titleCaseUppercase(orgName)
	if titled != "" {
		variants = append(variants, titled)
	}

	canonical := canonicalCompanyName(orgName)
	if canonical != "" {
		variants = append(variants, canonical, cases.Title(language.English).String(canonical))
	}
	return strutil.Unique(variants)
}

func titleCaseUppercase(value string) string {
	if value != strings.ToUpper(value) || value == strings.ToLower(value) {
		return value
	}
	return cases.Title(language.English).String(strings.ToLower(value))
}

func canonicalCompanyName(value string) string {
	words := strings.Fields(value)
	companyWords := make([]string, 0, len(words))
	for _, word := range words {
		normalized := strings.ToLower(strings.Trim(word, " .,;:()[]{}"))
		if !whoisdata.LegalSuffixes[normalized] {
			companyWords = append(companyWords, strings.Trim(word, " .,;:()[]{}"))
		}
	}
	return strings.Join(companyWords, " ")
}

func (p *WikidataPlugin) searchEntityIDs(
	ctx context.Context,
	variants []string,
) ([]string, error) {
	for _, variant := range variants {
		query := url.Values{
			"action":   {"wbsearchentities"},
			"format":   {"json"},
			"language": {"en"},
			"limit":    {"10"},
			"search":   {variant},
			"type":     {"item"},
			"uselang":  {"en"},
		}
		body, err := p.getWikidata(ctx, p.entityEndpoint()+"?"+query.Encode(), "application/json")
		if err != nil {
			return nil, err
		}

		var response entitySearchResponse
		if err := json.Unmarshal(body, &response); err != nil {
			return nil, fmt.Errorf("parse entity search response: %w", err)
		}
		entityIDs := make([]string, 0, len(response.Search))
		for _, result := range response.Search {
			if isWikidataEntityID(result.ID) {
				entityIDs = append(entityIDs, result.ID)
			}
		}
		if len(entityIDs) > 0 {
			return strutil.Unique(entityIDs), nil
		}
	}
	return []string{}, nil
}

func selectCompany(
	documents map[string]entityDocument,
	variants []string,
	knownDomain string,
) companyResolution {
	var best companyCandidate
	bestScore := 0
	isAmbiguous := false
	for entityID, document := range documents {
		candidate := scoreCompanyDocument(entityID, document, variants, knownDomain)
		switch {
		case candidate.matchScore > bestScore:
			best = candidate
			bestScore = candidate.matchScore
			isAmbiguous = false
		case candidate.matchScore > 0 && candidate.matchScore == bestScore:
			isAmbiguous = true
		}
	}
	if best.id == "" || isAmbiguous {
		return companyResolution{}
	}
	return companyResolution{id: best.id, matchKind: best.matchKind}
}

func scoreCompanyDocument(
	entityID string,
	document entityDocument,
	variants []string,
	knownDomain string,
) companyCandidate {
	candidate := companyCandidate{id: entityID}
	if labelsMatch(document.Labels, variants) {
		candidate.matchKind = wikidataMatchLabel
		candidate.matchScore += 3
	}
	if officialNamesMatch(document.Claims[wdPropertyOfficialName], variants) {
		if candidate.matchKind == "" {
			candidate.matchKind = wikidataMatchOfficialName
		}
		candidate.matchScore += 2
	}
	if aliasesMatch(document.Aliases, variants) {
		if candidate.matchKind == "" {
			candidate.matchKind = wikidataMatchAlias
		}
		candidate.matchScore++
	}
	matchesSite := slices.ContainsFunc(document.Claims[wdPropertyOfficialWebsite], func(statement entityStatement) bool {
		return websiteMatchesDomain(statementStringValue(statement), knownDomain)
	})
	if matchesSite {
		candidate.matchScore += 10
	}
	return candidate
}

func labelsMatch(labels map[string]entityLabel, variants []string) bool {
	return companyNamesMatch([]string{labels["en"].Value, labels["mul"].Value}, variants)
}

func aliasesMatch(aliases map[string][]entityLabel, variants []string) bool {
	values := []string{}
	for _, languageCode := range []string{"en", "mul"} {
		for _, alias := range aliases[languageCode] {
			values = append(values, alias.Value)
		}
	}
	return companyNamesMatch(values, variants)
}

func officialNamesMatch(statements []entityStatement, variants []string) bool {
	values := make([]string, 0, len(statements))
	for _, statement := range statements {
		values = append(values, statementTextValue(statement))
	}
	return companyNamesMatch(values, variants)
}

func companyNamesMatch(values, variants []string) bool {
	for _, value := range values {
		for _, variant := range variants {
			if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(variant)) {
				return true
			}
		}
	}
	return false
}

func websiteMatchesDomain(rawURL, knownDomain string) bool {
	known := normalizeKnownDomain(knownDomain)
	return known != "" && extractDomainFromURL(rawURL) == known
}

func normalizeKnownDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	if len(domain) >= len("www.") && strings.EqualFold(domain[:len("www.")], "www.") {
		domain = domain[len("www."):]
	}
	ascii, err := canonicalizeDomain(domain)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(ascii, ".")
}

func (p *WikidataPlugin) discoverEntityIDs(
	ctx context.Context,
	targetID string,
) ([]string, error, error) {
	properties := []string{wdPropertySubsidiary, wdPropertyParent, wdPropertyOwner}
	entityIDs := []string{}
	var queryErrs []error
	for _, property := range properties {
		query := discoveryQuery(targetID, property)
		if query == "" {
			return nil, nil, fmt.Errorf("invalid Wikidata entity ID %q", targetID)
		}
		bindings, err := executeSPARQL[discoveryBinding](p, ctx, query)
		if err != nil {
			queryErrs = append(queryErrs, fmt.Errorf("%s: %w", property, err))
			slog.Debug("wikidata: relationship discovery failed", "property", property, "error", err)
			continue
		}
		entityIDs = append(entityIDs, discoveredEntityIDs(bindings)...)
	}
	if len(queryErrs) == len(properties) {
		return nil, nil, fmt.Errorf("all relationship discovery queries failed: %w", errors.Join(queryErrs...))
	}
	entityIDs = slices.DeleteFunc(entityIDs, func(entityID string) bool {
		return entityID == targetID
	})
	slices.Sort(entityIDs)
	return strutil.Unique(entityIDs), errors.Join(queryErrs...), nil
}

func discoveryQuery(targetID, property string) string {
	if !isWikidataEntityID(targetID) {
		return ""
	}
	switch property {
	case wdPropertySubsidiary:
		return fmt.Sprintf(`
SELECT DISTINCT ?entity WHERE {
  wd:%s wdt:%s ?entity .
}
LIMIT %d
`, targetID, wdPropertySubsidiary, wikidataMaxCandidates)
	case wdPropertyParent:
		return fmt.Sprintf(`
SELECT DISTINCT ?entity WHERE {
  ?entity wdt:%s wd:%s .
}
LIMIT %d
`, wdPropertyParent, targetID, wikidataMaxCandidates)
	case wdPropertyOwner:
		return fmt.Sprintf(`
SELECT DISTINCT ?entity WHERE {
  ?entity p:%s ?stmt .
  ?stmt a wikibase:BestRank ;
        ps:%s wd:%s .
  ?entity wdt:%s ?website .
  FILTER(?entity != wd:%s)
  FILTER NOT EXISTS {
    ?stmt pq:%s ?end .
    FILTER(?end < NOW())
  }
}
LIMIT %d
`, wdPropertyOwner, wdPropertyOwner, targetID, wdPropertyOfficialWebsite, targetID, wdPropertyEndTime, wikidataMaxCandidates)
	default:
		return ""
	}
}

func discoveredEntityIDs(bindings []discoveryBinding) []string {
	entityIDs := make([]string, 0, len(bindings))
	for _, binding := range bindings {
		if entityID := extractEntityID(binding.Entity.Value); entityID != "" {
			entityIDs = append(entityIDs, entityID)
		}
	}
	slices.Sort(entityIDs)
	return strutil.Unique(entityIDs)
}

func (p *WikidataPlugin) fetchEntities(
	ctx context.Context,
	entityIDs []string,
	props string,
) (map[string]entityDocument, error) {
	documents := make(map[string]entityDocument, len(entityIDs))
	for batch := range slices.Chunk(entityIDs, wikidataBatchSize) {
		query := url.Values{
			"action":           {"wbgetentities"},
			"format":           {"json"},
			"ids":              {strings.Join(batch, "|")},
			"languagefallback": {"1"},
			"languages":        {"en|mul"},
			"props":            {props},
		}
		body, err := p.getWikidata(ctx, p.entityEndpoint()+"?"+query.Encode(), "application/json")
		if err != nil {
			return nil, err
		}

		var response entityResponse
		if err := json.Unmarshal(body, &response); err != nil {
			return nil, fmt.Errorf("parse entity response: %w", err)
		}
		for entityID, document := range response.Entities {
			documents[entityID] = document
		}
	}
	return documents, nil
}

func (p *WikidataPlugin) entityEndpoint() string {
	if p.entityURL != "" {
		return p.entityURL
	}
	return wikidataEntityEndpoint
}

func extractTargetRootDomains(document entityDocument, now time.Time) map[string]struct{} {
	websites := bestWebsitesByDomain(websiteClaimsFromDocument(document), now)
	roots := make(map[string]struct{}, len(websites))
	for _, website := range websites {
		if root := registeredRootDomain(website.domain); root != "" {
			roots[root] = struct{}{}
		}
	}
	return roots
}

func buildEntityEvidence(
	targetID string,
	candidateIDs []string,
	documents map[string]entityDocument,
) []entityEvidence {
	entities := make(map[string]*entityEvidence, len(candidateIDs))
	for _, candidateID := range candidateIDs {
		document := documents[candidateID]
		entities[candidateID] = &entityEvidence{
			id:   candidateID,
			name: entityName(document, candidateID),
		}
	}

	for _, statement := range documents[targetID].Claims[wdPropertySubsidiary] {
		candidateID := statementEntityID(statement)
		if entity := entities[candidateID]; entity != nil {
			entity.relationships = append(entity.relationships, relationshipClaim{
				datedClaim: datedClaimFromStatement(statement),
				property:   wdPropertySubsidiary,
			})
		}
	}

	for _, candidateID := range candidateIDs {
		addCandidateClaims(entities[candidateID], targetID, documents)
	}

	result := make([]entityEvidence, 0, len(candidateIDs))
	for _, candidateID := range candidateIDs {
		result = append(result, *entities[candidateID])
	}
	return result
}

func addCandidateClaims(
	entity *entityEvidence,
	targetID string,
	documents map[string]entityDocument,
) {
	document := documents[entity.id]
	for _, statement := range bestRankStatements(document.Claims[wdPropertyParent]) {
		parentID := statementEntityID(statement)
		claim := affiliationClaim{
			datedClaim: datedClaimFromStatement(statement),
			property:   wdPropertyParent,
			entityID:   parentID,
			name:       entityName(documents[parentID], parentID),
		}
		entity.affiliations = append(entity.affiliations, claim)
		if parentID == targetID {
			entity.relationships = append(entity.relationships, relationshipClaim{
				datedClaim: claim.datedClaim,
				property:   wdPropertyParent,
			})
		}
	}

	for _, statement := range bestRankStatements(document.Claims[wdPropertyOwner]) {
		ownerID := statementEntityID(statement)
		claim := affiliationClaim{
			datedClaim: datedClaimFromStatement(statement),
			property:   wdPropertyOwner,
			entityID:   ownerID,
			name:       entityName(documents[ownerID], ownerID),
		}
		entity.affiliations = append(entity.affiliations, claim)
		if ownerID == targetID {
			entity.relationships = append(entity.relationships, relationshipClaim{
				datedClaim: claim.datedClaim,
				property:   wdPropertyOwner,
				proportion: statementQualifierProportion(statement),
			})
		}
	}

	entity.instanceTypes = instanceTypeIDs(document.Claims[wdPropertyInstanceOf])
	entity.websites = append(entity.websites, websiteClaimsFromDocument(document)...)
}

func bestRankStatements(statements []entityStatement) []entityStatement {
	preferred := make([]entityStatement, 0, len(statements))
	normal := make([]entityStatement, 0, len(statements))
	for _, statement := range statements {
		if isDeprecatedRank(statement.Rank) {
			continue
		}
		if isPreferredRank(statement.Rank) {
			preferred = append(preferred, statement)
			continue
		}
		normal = append(normal, statement)
	}
	if len(preferred) > 0 {
		return preferred
	}
	return normal
}

func isDeprecatedRank(rank string) bool {
	return rank == "deprecated" || strings.HasSuffix(rank, "DeprecatedRank")
}

func isPreferredRank(rank string) bool {
	return rank == "preferred" || strings.HasSuffix(rank, "PreferredRank")
}

func instanceTypeIDs(statements []entityStatement) []string {
	types := make([]string, 0, len(statements))
	for _, statement := range statements {
		if isDeprecatedRank(statement.Rank) {
			continue
		}
		if instanceID := statementEntityID(statement); instanceID != "" {
			types = append(types, instanceID)
		}
	}
	return strutil.Unique(types)
}

func websiteClaimsFromDocument(document entityDocument) []websiteClaim {
	websites := make([]websiteClaim, 0, len(document.Claims[wdPropertyOfficialWebsite]))
	for _, statement := range document.Claims[wdPropertyOfficialWebsite] {
		website := statementStringValue(statement)
		if domain := extractDomainFromURL(website); domain != "" {
			websites = append(websites, websiteClaim{
				datedClaim: datedClaimFromStatement(statement),
				url:        website,
				domain:     domain,
			})
		}
	}
	return websites
}

func datedClaimFromStatement(statement entityStatement) datedClaim {
	end, endedUnknown := statementEndTime(statement)
	return datedClaim{
		statement:    statement.ID,
		rank:         statement.Rank,
		start:        statementQualifierTime(statement, wdPropertyStartTime),
		end:          end,
		endedUnknown: endedUnknown,
		referenced:   hasSourceReference(statement.References),
	}
}

func statementEndTime(statement entityStatement) (time.Time, bool) {
	var end time.Time
	endedUnknown := false
	for _, snak := range statement.Qualifiers[wdPropertyEndTime] {
		switch snak.SnakType {
		case "novalue":
			continue
		case "", "value":
			// parse below
		default:
			endedUnknown = true
			continue
		}

		var value entityTimeValue
		if err := json.Unmarshal(snak.DataValue.Value, &value); err != nil {
			endedUnknown = true
			continue
		}
		parsed := parseWikidataTime(value.Time)
		if parsed.IsZero() {
			endedUnknown = true
			continue
		}
		if end.IsZero() || parsed.Before(end) {
			end = parsed
		}
	}
	return end, endedUnknown
}

func hasSourceReference(references []entityReference) bool {
	return slices.ContainsFunc(references, func(reference entityReference) bool {
		return len(reference.Snaks[wdPropertyReferenceURL]) > 0 ||
			len(reference.Snaks[wdPropertyStatedIn]) > 0
	})
}

func isValueSnak(snak entitySnak) bool {
	return snak.SnakType == "" || snak.SnakType == "value"
}

func statementEntityID(statement entityStatement) string {
	if !isValueSnak(statement.MainSnak) {
		return ""
	}
	var value entityIDValue
	if err := json.Unmarshal(statement.MainSnak.DataValue.Value, &value); err != nil {
		return ""
	}
	return value.ID
}

func statementStringValue(statement entityStatement) string {
	if !isValueSnak(statement.MainSnak) {
		return ""
	}
	var value string
	if err := json.Unmarshal(statement.MainSnak.DataValue.Value, &value); err != nil {
		return ""
	}
	return value
}

func statementTextValue(statement entityStatement) string {
	if !isValueSnak(statement.MainSnak) {
		return ""
	}
	var value struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(statement.MainSnak.DataValue.Value, &value); err != nil {
		return ""
	}
	return value.Text
}

func statementQualifierTime(statement entityStatement, property string) time.Time {
	qualifiers := statement.Qualifiers[property]
	if len(qualifiers) == 0 || !isValueSnak(qualifiers[0]) {
		return time.Time{}
	}
	var value entityTimeValue
	if err := json.Unmarshal(qualifiers[0].DataValue.Value, &value); err != nil {
		return time.Time{}
	}
	return parseWikidataTime(value.Time)
}

func statementQualifierProportion(statement entityStatement) proportionClaim {
	qualifiers := statement.Qualifiers[wdPropertyProportion]
	if len(qualifiers) == 0 {
		return proportionClaim{}
	}
	if len(qualifiers) > 1 || !isValueSnak(qualifiers[0]) {
		return proportionClaim{present: true}
	}

	var value entityQuantityValue
	if err := json.Unmarshal(qualifiers[0].DataValue.Value, &value); err != nil {
		return proportionClaim{present: true}
	}
	amount, err := strconv.ParseFloat(value.Amount, 64)
	if err != nil || math.IsNaN(amount) || math.IsInf(amount, 0) || amount <= 0 {
		return proportionClaim{present: true}
	}

	switch value.Unit {
	case wdUnitRatio:
		if amount > 1.0 {
			return proportionClaim{present: true}
		}
		return proportionClaim{present: true, valid: true, ratio: amount}
	case wdUnitPercent:
		if amount > 100.0 {
			return proportionClaim{present: true}
		}
		return proportionClaim{present: true, valid: true, ratio: amount / 100.0}
	default:
		return proportionClaim{present: true}
	}
}

func entityName(document entityDocument, fallback string) string {
	if label := document.Labels["en"].Value; label != "" {
		return label
	}
	if label := document.Labels["mul"].Value; label != "" {
		return label
	}
	return fallback
}

func executeSPARQL[T any](
	plugin *WikidataPlugin,
	ctx context.Context,
	query string,
) ([]T, error) {
	body, err := plugin.executeSPARQL(ctx, query)
	if err != nil {
		return nil, err
	}

	var response sparqlResponse[T]
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	return response.Results.Bindings, nil
}

func (p *WikidataPlugin) executeSPARQL(ctx context.Context, query string) ([]byte, error) {
	requestURL := p.sparqlEndpoint() + "?query=" + url.QueryEscape(query) + "&format=json"
	return p.getWikidata(ctx, requestURL, "application/sparql-results+json")
}

func (p *WikidataPlugin) getWikidata(
	ctx context.Context,
	requestURL string,
	accept string,
) ([]byte, error) {
	for attempt := 1; attempt <= wikidataMaxAttempts; attempt++ {
		body, retryAfter, err := p.getWikidataOnce(ctx, requestURL, accept)
		if err == nil {
			return body, nil
		}
		if attempt == wikidataMaxAttempts || retryAfter < 0 {
			return nil, err
		}
		if err := waitForWikidataRetry(ctx, retryAfter, attempt); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("wikidata request attempts exhausted")
}

func (p *WikidataPlugin) getWikidataOnce(
	ctx context.Context,
	requestURL string,
	accept string,
) ([]byte, time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, -1, fmt.Errorf("create request: %w", err)
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("User-Agent", "Pius/1.0 (https://github.com/praetorian-inc/pius)")

	response, err := p.httpClient.Do(request)
	if err != nil {
		return nil, -1, fmt.Errorf("execute request: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		retryAfter := time.Duration(-1)
		if response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= http.StatusInternalServerError {
			retryAfter = parseRetryAfter(response.Header.Get("Retry-After"))
		}
		return nil, retryAfter, fmt.Errorf("unexpected status: %d", response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, wikidataMaxResponse+1))
	if err != nil {
		return nil, time.Second, fmt.Errorf("read response: %w", err)
	}
	if len(body) > wikidataMaxResponse {
		return nil, -1, fmt.Errorf("response too large (>%d bytes)", wikidataMaxResponse)
	}
	return body, 0, nil
}

func parseRetryAfter(value string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || seconds < 1 {
		return time.Second
	}
	return time.Duration(seconds) * time.Second
}

func waitForWikidataRetry(ctx context.Context, retryAfter time.Duration, attempt int) error {
	if retryAfter <= 0 {
		retryAfter = time.Duration(attempt) * time.Second
	}
	timer := time.NewTimer(retryAfter)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func isWikidataEntityID(entityID string) bool {
	if len(entityID) < 2 || entityID[0] != 'Q' || entityID[1] == '0' {
		return false
	}
	_, err := strconv.ParseUint(entityID[1:], 10, 64)
	return err == nil
}

func extractEntityID(uri string) string {
	if index := strings.LastIndex(uri, "/"); index >= 0 {
		return uri[index+1:]
	}
	return uri
}

func extractDomainFromURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return ""
	}
	host := parsed.Hostname()
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	ascii, err := canonicalizeDomain(host)
	if err != nil {
		return ""
	}
	ascii = strings.TrimPrefix(ascii, "www.")
	if ascii == "" || len(ascii) > 253 || !strings.Contains(ascii, ".") || net.ParseIP(ascii) != nil {
		return ""
	}
	labels := strings.Split(ascii, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
	}
	if !isValidASCIITLD(labels[len(labels)-1]) {
		return ""
	}
	return ascii
}

func isValidASCIITLD(tld string) bool {
	if strings.HasPrefix(tld, "xn--") {
		return len(tld) > 4
	}
	if len(tld) < 2 {
		return false
	}
	for i := range len(tld) {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	return true
}

func registeredRootDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return ""
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(domain)
	if err != nil {
		return domain
	}
	return root
}
