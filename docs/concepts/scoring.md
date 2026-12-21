# Scoring

`arh score` evaluates six weighted factors on a 0–100 scale. The default weights are severity 25, exposure 20, exploitability 20, asset and data sensitivity 15, reachability 10 and recurrence or age 10. Critical overrides have a recorded reason. The normal thresholds are 40 for medium, 70 for high and 85 for Critical Now.

The EPSS probability threshold is 0.1 and the percentile threshold is 0.9. They serve different scoring functions. The SSVC-style decision path uses KEV membership or an explicit `ssvc.public_evidence_ref` in the asset policy for reported exploitation evidence. Its `none` branch also covers missing observations. Check `payload.priority.missing` before drawing a conclusion. An empty KEV response leaves the previous catalog reading in place.

A matching row in `ARH_SSVC_TREE_PATH` takes precedence over the asset decision, then the built-in tree supplies the fallback. The resulting decision also feeds the score and the optional `ARH_SLA_POLICY=risk-factor` clock. The trace records the policy identifier, assessment, input date, age in days and available signals. A recorded age is information for review. There is no automatic freshness threshold.

Use `arh groups show FG-001`, `arh ssvc explain FG-001` and `arh tasks show TASK-001` with actual IDs. Explanation uses the stored assessment until the next score run. `arh audit list --action priority.change` shows the previous and current decisions.

Routing and scoring synchronize active tasks from their creation date. A higher priority may shorten a deadline. Lowering priority preserves an earlier deadline. The service preserves values that diverge from their recorded policy baseline and lists them in `review_fields`. A legacy task without a baseline needs review when it differs from policy.

## Inspect a decision

In a fresh checkout with the CLI installed, use a new workspace and leave
`ARH_SSVC_TREE_PATH` unset for the first run.

```sh
arh init
arh ingest file --source trivy --format json --path samples/trivy.json
arh normalize --run latest
arh correlate
arh score
arh ssvc explain FG-001 --format json
```

The Stakeholder-Specific Vulnerability Categorization (SSVC) assessment
for this example has six fields.

```json
{
  "source": "builtin",
  "decision": "track",
  "exploitation": "none",
  "automatable": "no",
  "technical_impact": "total",
  "mission_wellbeing": "medium"
}
```

Read `source` and `decision` in scripts. The other four values identify
the decision path. Run `arh ssvc explain FG-001` for a text rendering.

```text
exploitation=none, automatable=no, technical_impact=total, mission_wellbeing=medium -> track
```

## Override one decision

The file `samples/ssvc-tree.yml` changes the outcome for that exact
combination. Rows belong to a nonempty `tree` list.

```yaml
tree:
  - exploitation: none
    automatable: "no"
    technical_impact: total
    mission_wellbeing: medium
    decision: attend
```

| Key | Values |
| --- | --- |
| `exploitation` | `none`, `poc`, `active` |
| `automatable` | `"yes"`, `"no"` |
| `technical_impact` | `partial`, `total` |
| `mission_wellbeing` | `low`, `medium`, `high` |
| `decision` | `track`, `"track*"`, `attend`, `act` |

On Linux, run `ARH_SSVC_TREE_PATH=samples/ssvc-tree.yml arh score`.
In PowerShell, set `$env:ARH_SSVC_TREE_PATH = "samples/ssvc-tree.yml"`,
then run `arh score`. Run the JSON command again. Expect `custom-tree`
and `attend`. To restore the default, unset the variable and score again.

Duplicate paths and invalid values stop scoring. An unmatched path falls
back to the asset policy, then the built-in rule. To reproduce a specific
[CISA decision table](https://www.cisa.gov/ssvc-calculator), map the
selected revision to these inputs and check all 36 input combinations
against the original outcomes. Record the revision alongside your policy.
If the inputs or outcomes differ, document that difference. The single
example above represents a local decision only.
