import { CATEGORY_LABELS, STAGE_LABELS } from "../../../models/constants";
import type { BlockInfo } from "../../../models/types";
import { Badge } from "../common/Badge";

export function BlockedNotice({ block }: { block: BlockInfo }) {
  return (
    <div className="blocked-notice" role="note">
      <div className="blocked-title">
        <Badge tone="block">Blocked</Badge>
        <strong>{CATEGORY_LABELS[block.category]}</strong>
        <Badge tone={block.severity} icon={false}>{block.severity}</Badge>
      </div>
      <div className="blocked-meta">
        Layer: <strong>{STAGE_LABELS[block.layer]}</strong>
        {block.stage && <> · sub-stage <code>{block.stage}</code></>}
      </div>
      {block.reason && <div className="blocked-reason">{block.reason}</div>}
    </div>
  );
}
