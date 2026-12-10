# Wikidata domain discovery

The Wikidata plugin finds domains published for an organization's subsidiaries and owned properties. It treats Wikidata as a source of reviewable leads, not proof of ownership: corporate records can be stale, incomplete, or contradictory.

```mermaid
flowchart LR
    A[Organization name] --> B[Resolve target item]
    B --> C[Discover related item IDs]
    C --> D[Fetch complete statements]
    D --> E[Check rank, dates, conflicts, and ownership filters]
    E --> F[Validate official website]
    F --> G[Confidence-scored domain]
```

## How it works

1. **Resolve the organization.** Search results are checked against labels, aliases, and official names. A supplied domain is a strong disambiguator. If the best match is tied, the plugin returns nothing rather than choosing an arbitrary Wikidata item.
2. **Find candidate entities.** Three small SPARQL queries run against Wikidata (capped at 500 candidates each, with self-loops filtered out):
   - the target lists the candidate as a subsidiary via truthy `wdt:P355`
   - the candidate lists the target as its parent organization (`P749`)
   - the candidate lists the target as its owner (`P127`) via a `wikibase:BestRank` statement with no past end time (`P582`) and an official website (`P856`)
3. **Fetch the evidence.** The plugin retrieves `labels|claims` for the target and discovered candidates in batches of 25 items, including ranks, date and proportion qualifiers, and references. It does not eagerly fetch labels for competing third-party owners because conflicting items are suppressed below the noise floor.
4. **Evaluate locally.**
   - **Rank precedence:** `PreferredRank` precedence is applied to `P749` and `P127` statements only (deprecated statements are always ignored). Local statement evaluation does not collapse `P355` or `P856` to preferred rank so that all current regional official websites are preserved (note that `P355` SPARQL discovery still uses Wikidata's truthy `wdt:P355` predicate).
   - **Direct-child reconciliation:** Competing current `P749` or `P127` affiliations are ignored only when they point to the target or to a verified direct `P355`/`P749` subsidiary of the target (strictly 1 level; `P127`-only entities never qualify as verified subsidiaries).
   - **Noise floor:** Deprecated, future, ended (including `P582` `somevalue` unknown end dates, which fail closed as ended), and unreconciled conflicting relationships score below `ConfidenceLow` (**35**) and are suppressed rather than emitted at `0` or `10`.
   - **Owned-property (`P127`-only) filters:** Candidates backed solely by `P127` are suppressed if any usable `P127` claim carries a `P1107` (proportion) qualifier that is `< 50%` (unit-normalized across ratio `"1"` in `(0, 1]` and percentage `Q11229` in `(0, 100]`, failing closed on malformed, multi-value, non-value, or unknown-unit qualifiers), or if `P31` (instance of) includes non-web/physical/IP noise classes (TLDs, patents, buildings, shopping centers).
5. **Extract and validate domains.** A candidate must have a current `http`/`https` official website (`P856`). Hostnames are validated and Unicode IDNs are canonicalized to ASCII/punycode via `idna.Lookup.ToASCII` (rejecting IP literals, invalid/overlong labels, and non-alphabetic/non-punycode TLDs). For `P127`-only findings, URLs matching the target's active `P856` root domains or excluded archival/app-store/social/wiki/code platforms are skipped. Duplicate domains resolve deterministically: `P355`/`P749` (`relationship_type: "subsidiary"`) always beats `P127`-only (`relationship_type: "owned"`), then higher score, then lower Wikidata ID.
6. **Emit subsidiary names.** Every subsidiary (`P355`/`P749`) whose relationship passes the evaluation above is also emitted as an `organization-name` preseed, with or without a website. It is scored on the relationship alone (at most 55, so it always needs review) and deduplicated by case- and whitespace-insensitive name, keeping the highest score and then the lowest QID. `P127`-only owned properties, unlabeled items, the target itself, and names equal to the organization or target label are not emitted.

## Corroboration and confidence

`P355`/`P749` subsidiary relationships start at **40** (capped at **60**). `P127`-only owned-property relationships start at **35** (maximum **45**, with no reciprocal bonus):

| Evidence | Score |
|---|---:|
| Current subsidiary (`P355`) or parent (`P749`) relationship | 40 |
| Current owned-by (`P127`) relationship only | 35 |
| Relationship has a source URL (`P854`) or stated source (`P248`) | +5 |
| Relationship appears in both directions (`P355` and `P749`) | +10 |
| Official website statement has a source | +5 |

All emitted findings stay within `[35, 60]`, below Pius's high-confidence threshold (**65**), so every finding lands with `NeedsReview: true`. Ended (**10**) and conflicting (**0** or **10**) assessments fall below `ConfidenceLow` (**35**) and are suppressed.

Dates come from start time (`P580`) and end time (`P582`). A missing end date means "open-ended," not confirmed current ownership; the justification says this explicitly.

## Accepted residual risks

Wikidata is crowdsourced and frequently omits end dates (`P582`) or ownership proportions (`P1107`) on historical acquisitions and minority/institutional stakes. A stale or minority `P127` claim with no `P582` and no `P1107` can still surface as a `P127`-only lead; these findings are bounded to `35–45` confidence (`NeedsReview: true`), which gates review in Guard (`Pending` assets) and in the Pius CLI's default `--mode passive`. In Pius CLI `--mode all`, `pkg/runner/run.go` still passes all scored findings `>= ConfidenceLow` (**35**) (including `P749`, `P127`, `github-org`, and reverse-WHOIS leads) into Phase 3 active plugins such as `dns-permutation`.

## Endpoints

The plugin deliberately splits work between two public Wikidata endpoints:

- **`https://www.wikidata.org/w/api.php`**
  - `wbsearchentities` resolves the organization name.
  - `wbgetentities` fetches labels and complete claims in batches of up to 25 items (keeping large-entity responses well under the 10 MiB limit).
  - This API is the efficient way to retrieve statement ranks, qualifiers, and references.
- **`https://query.wikidata.org/sparql`**
  - Used only for the three relationship discovery lookups (`P355`, `P749`, and filtered `P127`), capped at 500 candidates each.
  - SPARQL is needed to discover items that point to the target, but broad statement queries are avoided because they are slower and more likely to be rate-limited.

Completed findings use Pius's 24-hour Wikidata cache; partial discovery runs (where one or two SPARQL discovery queries fail) are not cached. Transient `429` and `5xx` responses are retried up to three times; malformed or incomplete evidence does not produce a finding.
