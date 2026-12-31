import { STAGE_LABELS, STAGE_SHORT, STATUS_LABELS } from "../../../models/constants";
import type { SecurityTelemetry } from "../../../models/types";
import { Badge } from "../common/Badge";

/** Compact row: one badge per pipeline stage, in canonical order. */
export function SecurityBadges({ security }: { security: SecurityTelemetry }) {
  return (
    <ul className="stage-badges" aria-label="Security pipeline stages">
      {security.stages.map((st) => (
        <li key={st.name}>
          <Badge tone={st.status} title={`${STAGE_LABELS[st.name]}: ${STATUS_LABELS[st.status]}`}>
            {STAGE_SHORT[st.name]}
          </Badge>
        </li>
      ))}
    </ul>
  );
}
