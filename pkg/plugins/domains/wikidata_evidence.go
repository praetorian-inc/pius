package domains

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/praetorian-inc/pius/pkg/lib/strutil"
	"github.com/praetorian-inc/pius/pkg/plugins"
)

var excludedOwnedInstanceTypes = map[string]bool{
	"Q14296":    true, // top-level domain
	"Q29469":    true, // generic top-level domain
	"Q253623":   true, // patent
	"Q43305660": true, // United States patent
	"Q11315":    true, // shopping center
	"Q19860854": true, // destroyed building or structure
	"Q41176":    true, // building
	"Q1021645":  true, // office building
	"Q1497364":  true, // building complex
	"Q11755959": true, // multi-story urban building
}

var excludedOwnedHosts = map[string]bool{
	"play.google.com":           true,
	"apps.apple.com":            true,
	"itunes.apple.com":          true,
	"chromewebstore.google.com": true,
	"addons.mozilla.org":        true,
	"store.steampowered.com":    true,
}

var excludedOwnedRootDomains = map[string]bool{
	"loc.gov":          true,
	"pressdisplay.com": true,
	"archive.org":      true,
	"github.com":       true,
	"gitlab.com":       true,
	"youtube.com":      true,
	"facebook.com":     true,
	"twitter.com":      true,
	"x.com":            true,
	"instagram.com":    true,
	"linkedin.com":     true,
	"tiktok.com":       true,
	"wikipedia.org":    true,
	"wikidata.org":     true,
	"wikimedia.org":    true,
	"blogspot.com":     true,
	"wordpress.com":    true,
	"medium.com":       true,
	"linktr.ee":        true,
	"fandom.com":       true,
}

func verifiedDirectSubsidiaries(
	entities []entityEvidence,
	targetID string,
	now time.Time,
) map[string]bool {
	verified := make(map[string]bool)
	for _, entity := range entities {
		assessment := assessRelationship(entity, targetID, now, nil)
		if !assessment.ownedOnly && isEmittableAssessment(assessment) {
			verified[entity.id] = true
		}
	}
	return verified
}

func assessRelationship(
	entity entityEvidence,
	targetID string,
	now time.Time,
	verifiedSubsidiaries map[string]bool,
) relationshipAssessment {
	usable := make([]relationshipClaim, 0, len(entity.relationships))
	ended := make([]relationshipClaim, 0, len(entity.relationships))
	for _, claim := range entity.relationships {
		switch classifyClaim(claim.datedClaim, now) {
		case claimOpenEnded, claimActive:
			usable = append(usable, claim)
		case claimEnded:
			ended = append(ended, claim)
		}
	}
	if len(usable) == 0 {
		return assessEndedRelationship(entity, targetID, ended, now, verifiedSubsidiaries)
	}

	ownedOnly := !hasSubsidiaryRelationship(usable)
	baseScore := wikidataBaseScore
	if ownedOnly {
		baseScore = wikidataOwnedBaseScore
	}

	assessment := relationshipAssessment{
		score:           baseScore,
		status:          relationshipClaimStatus(usable),
		details:         relationshipDetails(usable),
		referenced:      hasReferencedRelationship(usable),
		reciprocal:      hasReciprocalRelationship(usable),
		ownedOnly:       ownedOnly,
		hasRelationship: true,
	}

	conflict := assessRelationshipConflict(entity, targetID, usable, ended, now, verifiedSubsidiaries)
	if len(conflict.details) > 0 {
		assessment.score = wikidataEndedScore
		if conflict.hasOtherAffiliation {
			assessment.score = wikidataOtherOwnerScore
		}
		assessment.status = "conflicting"
		assessment.note = strings.Join(conflict.details, " ")
		return assessment
	}

	if assessment.referenced {
		assessment.score += wikidataReferenceScore
	}
	if assessment.reciprocal {
		assessment.score += wikidataReciprocalScore
	}
	assessment.score = min(assessment.score, wikidataMaxScore)
	assessment.note = relationshipDateNote(usable)
	return assessment
}

func assessEndedRelationship(
	entity entityEvidence,
	targetID string,
	ended []relationshipClaim,
	now time.Time,
	verifiedSubsidiaries map[string]bool,
) relationshipAssessment {
	if len(ended) == 0 {
		return relationshipAssessment{}
	}

	assessment := relationshipAssessment{
		score:           wikidataEndedScore,
		status:          "ended",
		details:         relationshipDetails(ended),
		note:            endedRelationshipDateNote(ended),
		referenced:      hasReferencedRelationship(ended),
		reciprocal:      hasReciprocalRelationship(ended),
		ownedOnly:       !hasSubsidiaryRelationship(ended),
		hasRelationship: true,
	}
	conflict := assessRelationshipConflict(entity, targetID, nil, nil, now, verifiedSubsidiaries)
	if conflict.hasOtherAffiliation {
		assessment.score = wikidataOtherOwnerScore
		assessment.status = "conflicting"
		assessment.note += " " + strings.Join(conflict.details, " ")
	}
	return assessment
}

func endedRelationshipDateNote(claims []relationshipClaim) string {
	latestEnd := time.Time{}
	for _, claim := range claims {
		if claim.endedUnknown {
			return "Wikidata records this relationship as ended."
		}
		if claim.end.After(latestEnd) {
			latestEnd = claim.end
		}
	}
	if latestEnd.IsZero() {
		return "Wikidata records this relationship as ended."
	}
	return fmt.Sprintf("Wikidata records this relationship as ended on %s.", formatWikidataDate(latestEnd))
}

type claimState int

const (
	claimOpenEnded claimState = iota
	claimActive
	claimFuture
	claimEnded
	claimDeprecated
)

func classifyClaim(claim datedClaim, now time.Time) claimState {
	if isDeprecatedRank(claim.rank) {
		return claimDeprecated
	}
	if !claim.start.IsZero() && claim.start.After(now) {
		return claimFuture
	}
	if claim.endedUnknown {
		return claimEnded
	}
	if claim.end.IsZero() {
		return claimOpenEnded
	}
	if claim.end.After(now) {
		return claimActive
	}
	return claimEnded
}

type relationshipConflict struct {
	details             []string
	hasOtherAffiliation bool
}

func assessRelationshipConflict(
	entity entityEvidence,
	targetID string,
	usable []relationshipClaim,
	ended []relationshipClaim,
	now time.Time,
	verifiedSubsidiaries map[string]bool,
) relationshipConflict {
	var conflict relationshipConflict
	if endedRelationshipConflicts(usable, ended) {
		conflict.details = append(conflict.details, "Wikidata also records this relationship as ended.")
	}

	otherParents := currentAffiliationNames(
		entity.affiliations,
		targetID,
		wdPropertyParent,
		now,
		verifiedSubsidiaries,
	)
	if len(otherParents) > 0 {
		conflict.hasOtherAffiliation = true
		conflict.details = append(conflict.details,
			fmt.Sprintf("Wikidata also lists %s as a parent organization.", quotedList(otherParents)))
	}
	otherOwners := currentAffiliationNames(
		entity.affiliations,
		targetID,
		wdPropertyOwner,
		now,
		verifiedSubsidiaries,
	)
	if len(otherOwners) > 0 {
		conflict.hasOtherAffiliation = true
		conflict.details = append(conflict.details,
			fmt.Sprintf("Wikidata also lists %s as an owner.", quotedList(otherOwners)))
	}
	if len(conflict.details) > 0 {
		conflict.details = append(conflict.details, "The relationship should be reviewed before treating the domain as in scope.")
	}
	return conflict
}

func endedRelationshipConflicts(usable, ended []relationshipClaim) bool {
	if len(ended) == 0 {
		return false
	}

	latestEnd := time.Time{}
	for _, claim := range ended {
		if claim.endedUnknown {
			return true
		}
		if claim.end.After(latestEnd) {
			latestEnd = claim.end
		}
	}
	if latestEnd.IsZero() {
		return true
	}
	for _, claim := range usable {
		if !claim.start.IsZero() && claim.start.After(latestEnd) {
			return false
		}
	}
	return true
}

func currentAffiliationNames(
	affiliations []affiliationClaim,
	targetID string,
	property string,
	now time.Time,
	verifiedSubsidiaries map[string]bool,
) []string {
	names := []string{}
	for _, affiliation := range affiliations {
		if affiliation.property != property ||
			affiliation.entityID == "" ||
			affiliation.entityID == targetID ||
			verifiedSubsidiaries[affiliation.entityID] {
			continue
		}
		state := classifyClaim(affiliation.datedClaim, now)
		if state != claimOpenEnded && state != claimActive {
			continue
		}
		names = append(names, affiliation.name)
	}
	slices.Sort(names)
	return strutil.Unique(names)
}

func relationshipDetails(claims []relationshipClaim) []string {
	details := make([]string, 0, len(claims))
	for _, claim := range claims {
		switch claim.property {
		case wdPropertySubsidiary:
			details = append(details, fmt.Sprintf("subsidiary (%s)", wdPropertySubsidiary))
		case wdPropertyParent:
			details = append(details, fmt.Sprintf("parent organization (%s)", wdPropertyParent))
		case wdPropertyOwner:
			details = append(details, fmt.Sprintf("owned by (%s)", wdPropertyOwner))
		}
	}
	slices.Sort(details)
	return strutil.Unique(details)
}

func hasSubsidiaryRelationship(claims []relationshipClaim) bool {
	return slices.ContainsFunc(claims, func(claim relationshipClaim) bool {
		return claim.property == wdPropertySubsidiary || claim.property == wdPropertyParent
	})
}

func isEmittableAssessment(assessment relationshipAssessment) bool {
	if !assessment.hasRelationship {
		return false
	}
	if assessment.status != "active" && assessment.status != "open_ended" {
		return false
	}
	return assessment.score >= plugins.ConfidenceLow
}

func shouldSuppressOwnedEntity(entity entityEvidence, now time.Time) bool {
	return hasExcludedOwnedInstanceType(entity.instanceTypes) ||
		hasDisallowedOwnershipProportion(entity, now)
}

func hasExcludedOwnedInstanceType(instanceTypes []string) bool {
	return slices.ContainsFunc(instanceTypes, func(instanceType string) bool {
		return excludedOwnedInstanceTypes[instanceType]
	})
}

func hasDisallowedOwnershipProportion(entity entityEvidence, now time.Time) bool {
	for _, claim := range entity.relationships {
		if claim.property != wdPropertyOwner {
			continue
		}
		state := classifyClaim(claim.datedClaim, now)
		if state != claimOpenEnded && state != claimActive {
			continue
		}
		if claim.proportion.present &&
			(!claim.proportion.valid || claim.proportion.ratio < wikidataMinOwnershipProportion) {
			return true
		}
	}
	return false
}

func shouldSkipOwnedWebsite(domain string, targetRootDomains map[string]struct{}) bool {
	if _, sameTarget := targetRootDomains[registeredRootDomain(domain)]; sameTarget {
		return true
	}
	return isExcludedOwnedHost(domain)
}

func isExcludedOwnedHost(domain string) bool {
	domain = normalizeKnownDomain(domain)
	if domain == "" {
		return false
	}
	if excludedOwnedHosts[domain] {
		return true
	}
	for candidate := domain; candidate != ""; {
		if excludedOwnedRootDomains[candidate] {
			return true
		}
		_, rest, found := strings.Cut(candidate, ".")
		if !found {
			break
		}
		candidate = rest
	}
	return false
}

func hasReferencedRelationship(claims []relationshipClaim) bool {
	return slices.ContainsFunc(claims, func(claim relationshipClaim) bool {
		return claim.referenced
	})
}

func hasReciprocalRelationship(claims []relationshipClaim) bool {
	hasSubsidiary := slices.ContainsFunc(claims, func(claim relationshipClaim) bool {
		return claim.property == wdPropertySubsidiary
	})
	hasParent := slices.ContainsFunc(claims, func(claim relationshipClaim) bool {
		return claim.property == wdPropertyParent
	})
	return hasSubsidiary && hasParent
}

func relationshipClaimStatus(claims []relationshipClaim) string {
	if slices.ContainsFunc(claims, func(claim relationshipClaim) bool {
		return !claim.end.IsZero()
	}) {
		return "active"
	}
	return "open_ended"
}

func relationshipDateNote(claims []relationshipClaim) string {
	for _, claim := range claims {
		if !claim.end.IsZero() {
			return fmt.Sprintf("Wikidata dates the relationship through %s.", formatWikidataDate(claim.end))
		}
	}
	return "Wikidata does not provide an end date for the relationship."
}

func bestWebsitesByDomain(websites []websiteClaim, now time.Time) []websiteClaim {
	best := make(map[string]websiteClaim)
	for _, website := range websites {
		state := classifyClaim(website.datedClaim, now)
		if state != claimOpenEnded && state != claimActive {
			continue
		}

		current, exists := best[website.domain]
		if !exists || betterWebsite(website, current) {
			best[website.domain] = website
		}
	}

	domains := make([]string, 0, len(best))
	for domain := range best {
		domains = append(domains, domain)
	}
	slices.Sort(domains)

	result := make([]websiteClaim, 0, len(domains))
	for _, domain := range domains {
		result = append(result, best[domain])
	}
	return result
}

func betterWebsite(candidate, current websiteClaim) bool {
	if candidate.referenced != current.referenced {
		return candidate.referenced
	}
	return candidate.url < current.url
}

func websiteReferenceScore(website websiteClaim) int {
	if website.referenced {
		return wikidataReferenceScore
	}
	return 0
}

func wikidataJustification(
	orgName string,
	targetID string,
	entity entityEvidence,
	assessment relationshipAssessment,
	website websiteClaim,
) string {
	details := strings.Join(assessment.details, ", ")
	format := "Wikidata lists %q as a subsidiary of %q and lists %q as its official website (%s; Wikidata items %s and %s)."
	if assessment.ownedOnly {
		format = "Wikidata lists %q as owned by %q and lists %q as its official website (%s; Wikidata items %s and %s)."
	}
	justification := fmt.Sprintf(
		format,
		entity.name,
		orgName,
		website.url,
		details,
		targetID,
		entity.id,
	)

	justification += relationshipContext(assessment)
	if assessment.referenced && website.referenced {
		justification += " Wikidata includes source references for both the relationship and website statements."
	} else if assessment.referenced || website.referenced {
		justification += " Wikidata includes a source reference for part of this information."
	}
	return justification
}

func wikidataPreseedJustification(
	orgName string,
	targetID string,
	entity entityEvidence,
	assessment relationshipAssessment,
) string {
	justification := fmt.Sprintf(
		"Wikidata lists %q as a subsidiary of %q (%s; Wikidata items %s and %s).",
		entity.name,
		orgName,
		strings.Join(assessment.details, ", "),
		targetID,
		entity.id,
	)
	justification += relationshipContext(assessment)
	if assessment.referenced {
		justification += " Wikidata includes a source reference for the relationship."
	}

	return justification
}

func relationshipContext(assessment relationshipAssessment) string {
	context := ""
	if assessment.note != "" {
		context += " " + assessment.note
	}
	if assessment.reciprocal {
		context += " The relationship appears in both organizations' Wikidata records."
	}

	return context
}

func betterWikidataFinding(candidate, current plugins.Finding) bool {
	candidateSubsidiary := isSubsidiaryFinding(candidate)
	currentSubsidiary := isSubsidiaryFinding(current)
	if candidateSubsidiary != currentSubsidiary {
		return candidateSubsidiary
	}
	candidateScore := plugins.TotalConfidence(candidate)
	currentScore := plugins.TotalConfidence(current)
	if candidateScore != currentScore {
		return candidateScore > currentScore
	}

	candidateID, currentID := wikidataFindingID(candidate), wikidataFindingID(current)
	if len(candidateID) != len(currentID) {
		return len(candidateID) < len(currentID)
	}

	return candidateID < currentID
}

func isSubsidiaryFinding(finding plugins.Finding) bool {
	relationshipType, _ := finding.Data["relationship_type"].(string)
	return relationshipType == "subsidiary"
}

func wikidataFindingID(finding plugins.Finding) string {
	id, _ := finding.Data["wikidata_id"].(string)
	return id
}

// Case-insensitive, whitespace-normalized identity for a company name.
func companyNameKey(name string) string {
	return strings.ToLower(strings.Join(strings.Fields(name), " "))
}

func isPreseedCandidate(
	entity entityEvidence,
	targetID string,
	assessment relationshipAssessment,
	selfNames []string,
) bool {
	// P127-only entities are owned web properties, not subsidiaries.
	if assessment.ownedOnly || !isEmittableAssessment(assessment) {
		return false
	}
	// entityName falls back to the QID when no en/mul label resolved.
	if entity.id == targetID || entity.name == entity.id {
		return false
	}

	key := companyNameKey(entity.name)
	return key != "" && !slices.Contains(selfNames, key)
}

func keepBestFinding(best map[string]plugins.Finding, key string, finding plugins.Finding) {
	current, exists := best[key]
	if !exists || betterWikidataFinding(finding, current) {
		best[key] = finding
	}
}

func sortedFindings(best map[string]plugins.Finding) []plugins.Finding {
	findings := make([]plugins.Finding, 0, len(best))
	for _, key := range slices.Sorted(maps.Keys(best)) {
		findings = append(findings, best[key])
	}

	return findings
}

func quotedList(values []string) string {
	quoted := make([]string, len(values))
	for index, value := range values {
		quoted[index] = fmt.Sprintf("%q", value)
	}
	return strings.Join(quoted, ", ")
}

func parseWikidataTime(value string) time.Time {
	value = strings.TrimPrefix(value, "+")
	if len(value) < len("2006-01-02") {
		return time.Time{}
	}

	date := value[:len("2006-01-02")]
	parts := strings.Split(date, "-")
	if len(parts) != 3 {
		return time.Time{}
	}
	if parts[1] == "00" {
		parts[1] = "01"
	}
	if parts[2] == "00" {
		parts[2] = "01"
	}
	parsed, err := time.Parse(time.DateOnly, strings.Join(parts, "-"))
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func formatWikidataDate(value time.Time) string {
	return value.Format("January 2006")
}
