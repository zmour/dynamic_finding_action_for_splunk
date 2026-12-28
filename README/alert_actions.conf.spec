[dynamic_finding]
param.title = <string> Finding title, supports $result.<field>$ tokens.
param.status = <string> Status number, or a result field name holding it.
param.urgency_field = <string> Result field holding the urgency (critical, high, medium, low, informational).
param.owner = <string> Owner, or a result field name holding it.
param.next_steps = <string> Next steps text, supports $result.<field>$ tokens.
param.mitre = <string> Comma separated MITRE technique ids, or a result field name.
param.group_by = <string> Comma separated fields; one finding per group with a count.
param.condition_field = <string> Field tested before creating a finding.
param.condition_value = <string> Value the field must have; otherwise only a risk event is written.
param.risk_object_field = <string> Field holding the risk object for risk-only events.
param.risk_object_type = <string> Risk object type for risk-only events.
param.risk_score = <number> Risk score for risk-only events.
