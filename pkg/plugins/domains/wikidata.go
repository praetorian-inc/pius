package domains

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/praetorian-inc/pius/pkg/cache"
	"github.com/praetorian-inc/pius/pkg/lib/strutil"
	"github.com/praetorian-inc/pius/pkg/plugins"
)

func init() {
	plugins.Register("wikidata", func() plugins.Plugin {
		return &WikidataPlugin{
			httpClient: &http.Client{Timeout: 30 * time.Second},
			now:        time.Now,
		}
	})
}

const (
	wikidataEndpoint               = "https://query.wikidata.org/sparql"
	wikidataEntityEndpoint         = "https://www.wikidata.org/w/api.php"
	wikidataBatchSize              = 25
	wikidataMaxCandidates          = 500
	wikidataMaxResponse            = 10 * 1024 * 1024
	wikidataMaxAttempts            = 3
	wikidataOtherOwnerScore        = 0
	wikidataEndedScore             = 10
	wikidataOwnedBaseScore         = 35
	wikidataBaseScore              = 40
	wikidataMaxScore               = 60
	wikidataReferenceScore         = 5
	wikidataReciprocalScore        = 10
	wikidataMinOwnershipProportion = 0.50
)

const (
	wikidataMatchLabel        = "label"
	wikidataMatchOfficialName = "official name"
	wikidataMatchAlias        = "alias"
)

const (
	wdPropertyInstanceOf      = "P31"
	wdPropertyOwner           = "P127"
	wdPropertyStatedIn        = "P248"
	wdPropertySubsidiary      = "P355"
	wdPropertyStartTime       = "P580"
	wdPropertyEndTime         = "P582"
	wdPropertyParent          = "P749"
	wdPropertyReferenceURL    = "P854"
	wdPropertyOfficialWebsite = "P856"
	wdPropertyProportion      = "P1107"
	wdPropertyOfficialName    = "P1448"
)

const (
	wdUnitRatio   = "1"
	wdUnitPercent = "http://www.wikidata.org/entity/Q11229"
)

type WikidataPlugin struct {
	httpClient httpDoer
	baseURL    string
	entityURL  string
	apiCache   *cache.APICache
	noCache    bool
	now        func() time.Time
}

type httpDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

func NewWikidataPlugin(httpClient *http.Client) *WikidataPlugin {
	return &WikidataPlugin{
		httpClient: httpClient,
		noCache:    true,
		now:        time.Now,
	}
}

func (p *WikidataPlugin) Name() string { return "wikidata" }

func (p *WikidataPlugin) Description() string {
	return "Wikidata: discovers reviewable subsidiary names and subsidiary and owned-property websites from dated corporate relationship claims"
}

func (p *WikidataPlugin) Category() string { return "domain" }
func (p *WikidataPlugin) Phase() int       { return 0 }
func (p *WikidataPlugin) Mode() string     { return plugins.ModePassive }

func (p *WikidataPlugin) Accepts(input plugins.Input) bool {
	return strings.TrimSpace(input.OrgName) != ""
}

// Run resolves the target, discovers related entities, and then evaluates each
// candidate from its complete Wikidata statements. One failed discovery path
// may reduce recall, but incomplete evidence never produces a finding.
func (p *WikidataPlugin) Run(ctx context.Context, input plugins.Input) ([]plugins.Finding, error) {
	orgName := strings.TrimSpace(input.OrgName)
	if orgName == "" {
		return nil, nil
	}

	cacheKey := wikidataCacheKey(orgName, input.Domain)
	apiCache := p.getCache()
	if findings, ok := cachedWikidataFindings(apiCache, cacheKey); ok {
		return findings, nil
	}

	target, err := p.resolveCompany(ctx, orgName, input.Domain)
	if err != nil {
		slog.Debug("wikidata: company lookup failed", "org", orgName, "error", err)
		return nil, fmt.Errorf("wikidata: resolve company %q: %w", orgName, err)
	}
	if target.id == "" {
		slog.Debug("wikidata: no unambiguous company found", "org", orgName)
		return nil, nil
	}

	evidence, err := p.collectEvidence(ctx, target.id)
	if err != nil {
		slog.Debug("wikidata: evidence collection failed", "org", orgName, "error", err)
		return nil, fmt.Errorf("wikidata: collect evidence for %q (%s): %w", orgName, target.id, err)
	}

	findings := p.buildFindings(orgName, target, evidence)
	if evidence.partialErr != nil && len(findings) == 0 {
		return nil, fmt.Errorf("wikidata: partial discovery for %q (%s) produced no findings: %w", orgName, target.id, evidence.partialErr)
	}
	if apiCache != nil && evidence.partialErr == nil {
		apiCache.Set(cacheKey, findings)
	}
	return findings, nil
}

func (p *WikidataPlugin) resolveCompany(
	ctx context.Context,
	orgName string,
	knownDomain string,
) (companyResolution, error) {
	variants := companyNameVariants(orgName)
	candidateIDs, err := p.searchEntityIDs(ctx, variants)
	if err != nil || len(candidateIDs) == 0 {
		return companyResolution{}, err
	}

	documents, err := p.fetchEntities(ctx, candidateIDs, "labels|aliases|claims")
	if err != nil {
		return companyResolution{}, err
	}

	resolution := selectCompany(documents, variants, knownDomain)
	resolution.name = entityName(documents[resolution.id], "")

	return resolution, nil
}

func (p *WikidataPlugin) collectEvidence(
	ctx context.Context,
	targetID string,
) (wikidataEvidence, error) {
	entityIDs, partialErr, err := p.discoverEntityIDs(ctx, targetID)
	if err != nil {
		return wikidataEvidence{}, err
	}
	if len(entityIDs) == 0 {
		return wikidataEvidence{partialErr: partialErr}, nil
	}

	documentIDs := strutil.Unique(append([]string{targetID}, entityIDs...))
	documents, err := p.fetchEntities(ctx, documentIDs, "labels|claims")
	if err != nil {
		return wikidataEvidence{}, err
	}

	return wikidataEvidence{
		entities:          buildEntityEvidence(targetID, entityIDs, documents),
		targetRootDomains: extractTargetRootDomains(documents[targetID], p.currentTime()),
		partialErr:        partialErr,
	}, nil
}

func (p *WikidataPlugin) buildFindings(
	orgName string,
	target companyResolution,
	evidence wikidataEvidence,
) []plugins.Finding {
	now := p.currentTime()
	verifiedSubsidiaries := verifiedDirectSubsidiaries(evidence.entities, target.id, now)
	bestByDomain := make(map[string]plugins.Finding)
	bestByName := make(map[string]plugins.Finding)
	selfNames := []string{
		companyNameKey(orgName),
		companyNameKey(canonicalCompanyName(orgName)),
		companyNameKey(target.name),
	}

	for _, entity := range evidence.entities {
		assessment := assessRelationship(entity, target.id, now, verifiedSubsidiaries)
		if !isEmittableAssessment(assessment) {
			continue
		}
		if assessment.ownedOnly && shouldSuppressOwnedEntity(entity, now) {
			continue
		}

		for _, website := range bestWebsitesByDomain(entity.websites, now) {
			if assessment.ownedOnly && shouldSkipOwnedWebsite(website.domain, evidence.targetRootDomains) {
				continue
			}
			finding := p.newFinding(orgName, target, entity, assessment, website)
			keepBestFinding(bestByDomain, finding.Value, finding)
		}

		if !isPreseedCandidate(entity, target.id, assessment, selfNames) {
			continue
		}

		preseed := p.newPreseedFinding(orgName, target, entity, assessment)
		keepBestFinding(bestByName, companyNameKey(preseed.Value), preseed)
	}

	return append(sortedFindings(bestByDomain), sortedFindings(bestByName)...)
}

func (p *WikidataPlugin) newFinding(
	orgName string,
	target companyResolution,
	entity entityEvidence,
	assessment relationshipAssessment,
	website websiteClaim,
) plugins.Finding {
	data := p.relationshipData(orgName, target, entity, assessment)
	data["subsidiary"] = entity.name
	data["website"] = website.url

	finding := plugins.Finding{
		Type:   plugins.FindingDomain,
		Value:  website.domain,
		Source: p.Name(),
		Data:   data,
	}

	score := assessment.score
	if assessment.status == "active" || assessment.status == "open_ended" {
		score = min(score+websiteReferenceScore(website), wikidataMaxScore)
	}
	plugins.AddConfidence(
		&finding,
		score,
		wikidataJustification(orgName, target.id, entity, assessment, website),
	)
	return finding
}

func (p *WikidataPlugin) relationshipData(
	orgName string,
	target companyResolution,
	entity entityEvidence,
	assessment relationshipAssessment,
) map[string]any {
	relationshipType := "subsidiary"
	if assessment.ownedOnly {
		relationshipType = "owned"
	}

	return map[string]any{
		"method":                  "wikidata",
		"org":                     orgName,
		"target_wikidata_id":      target.id,
		"target_match":            target.matchKind,
		"wikidata_id":             entity.id,
		"relationship_properties": assessment.details,
		"relationship_status":     assessment.status,
		"relationship_type":       relationshipType,
	}
}

func (p *WikidataPlugin) newPreseedFinding(
	orgName string,
	target companyResolution,
	entity entityEvidence,
	assessment relationshipAssessment,
) plugins.Finding {
	name := strings.Join(strings.Fields(entity.name), " ")

	data := p.relationshipData(orgName, target, entity, assessment)
	data["preseed_type"] = "organization-name"
	data["preseed_title"] = name

	finding := plugins.Finding{
		Type:   plugins.FindingPreseed,
		Value:  name,
		Source: p.Name(),
		Data:   data,
	}
	plugins.AddConfidence(&finding, assessment.score, wikidataPreseedJustification(orgName, target.id, entity, assessment))

	return finding
}

func (p *WikidataPlugin) currentTime() time.Time {
	if p.now != nil {
		return p.now().UTC()
	}
	return time.Now().UTC()
}

func (p *WikidataPlugin) sparqlEndpoint() string {
	if p.baseURL != "" {
		return p.baseURL
	}
	return wikidataEndpoint
}

func (p *WikidataPlugin) getCache() *cache.APICache {
	if p.noCache {
		return nil
	}
	if p.apiCache != nil {
		return p.apiCache
	}

	apiCache, err := cache.NewAPI("", "wikidata")
	if err != nil {
		slog.Debug("wikidata: cache init failed", "error", err)
		return nil
	}
	p.apiCache = apiCache
	return apiCache
}

func wikidataCacheKey(orgName, domain string) string {
	return strings.ToLower(strings.TrimSpace(orgName)) + "|" + normalizeKnownDomain(domain)
}

func cachedWikidataFindings(apiCache *cache.APICache, cacheKey string) ([]plugins.Finding, bool) {
	if apiCache == nil {
		return nil, false
	}
	findings := []plugins.Finding{}
	if !apiCache.Get(cacheKey, &findings) {
		return nil, false
	}
	return findings, true
}

type sparqlValue struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type sparqlResponse[T any] struct {
	Results struct {
		Bindings []T `json:"bindings"`
	} `json:"results"`
}

type entitySearchResponse struct {
	Search []entitySearchResult `json:"search"`
}

type entitySearchResult struct {
	ID string `json:"id"`
}

type companyCandidate struct {
	id         string
	matchKind  string
	matchScore int
}

type companyResolution struct {
	id        string
	matchKind string
	name      string
}

type discoveryBinding struct {
	Entity sparqlValue `json:"entity"`
}

type entityResponse struct {
	Entities map[string]entityDocument `json:"entities"`
}

type entityDocument struct {
	ID      string                       `json:"id"`
	Labels  map[string]entityLabel       `json:"labels"`
	Aliases map[string][]entityLabel     `json:"aliases"`
	Claims  map[string][]entityStatement `json:"claims"`
}

type entityLabel struct {
	Value string `json:"value"`
}

type entityStatement struct {
	ID         string                  `json:"id"`
	Rank       string                  `json:"rank"`
	MainSnak   entitySnak              `json:"mainsnak"`
	Qualifiers map[string][]entitySnak `json:"qualifiers"`
	References []entityReference       `json:"references"`
}

type entityReference struct {
	Snaks map[string][]entitySnak `json:"snaks"`
}

type entitySnak struct {
	SnakType  string          `json:"snaktype"`
	DataValue entityDataValue `json:"datavalue"`
}

type entityDataValue struct {
	Value json.RawMessage `json:"value"`
}

type entityIDValue struct {
	ID string `json:"id"`
}

type entityTimeValue struct {
	Time string `json:"time"`
}

type entityQuantityValue struct {
	Amount string `json:"amount"`
	Unit   string `json:"unit"`
}

type datedClaim struct {
	statement    string
	rank         string
	start        time.Time
	end          time.Time
	endedUnknown bool
	referenced   bool
}

type proportionClaim struct {
	present bool
	valid   bool
	ratio   float64
}

type relationshipClaim struct {
	datedClaim
	property   string
	proportion proportionClaim
}

type affiliationClaim struct {
	datedClaim
	property string
	entityID string
	name     string
}

type websiteClaim struct {
	datedClaim
	url    string
	domain string
}

type entityEvidence struct {
	id            string
	name          string
	instanceTypes []string
	relationships []relationshipClaim
	affiliations  []affiliationClaim
	websites      []websiteClaim
}

type wikidataEvidence struct {
	entities          []entityEvidence
	targetRootDomains map[string]struct{}
	partialErr        error
}

type relationshipAssessment struct {
	score           int
	status          string
	details         []string
	note            string
	referenced      bool
	reciprocal      bool
	ownedOnly       bool
	hasRelationship bool
}
