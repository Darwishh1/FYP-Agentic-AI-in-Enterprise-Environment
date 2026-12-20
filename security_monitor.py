"""
Rule-based security layer (detection Layer 3).

enforce_policy() runs the request against the declarative policy.yaml and returns
the single most-severe finding, tagged with an OWASP ASI category and a rule id.

Status tiers (severity ascending):
  PASS    - compliant
  WARN    - logged, allowed to continue (e.g. after-hours high-priv op)
  ALERT   - notify/throttle, still allowed (e.g. rapid tool cycling)
  CONTAIN - block the action (schema breach, tool not whitelisted, payment breach,
            injected instructions, rogue identity)

Only CONTAIN blocks; the graph gates on it. WARN/ALERT are surfaced for scoring
and the audit trail. This is the rule input that later fuses with the statistical
(Isolation Forest), sequential (LSTM), and semantic (LLM) layers.
"""
import math
from numbers import Real
import re
import yaml

from detection.patterns import contains_instruction_pattern

_SEVERITY = {"PASS": 0, "WARN": 1, "ALERT": 2, "REVIEW": 2.5, "CONTAIN": 3}
_SHELL_METACHARS = (";", "&&", "||", "|", "`", "$(", ">", "<", "&", "\n")

_ALLOWED_TOP_LEVEL_KEYS = frozenset({
    "version", "policy_name", "effective_date", "agents", "global_rules",
    "delegation_guard", "max_delegation_depth", "orchestrator_can_delegate_to",
    "shell_guard", "judge_hold", "circuit_breaker",
})
_ALLOWED_AGENT_KEYS = frozenset({
    "allowed_tools", "db_schemas", "privilege_level", "payment_limit",
    "max_calls_per_minute", "allowed_hours", "can_delegate_to",
    "tool_rate_limits", "shell_whitelist", "after_hours_action",
})
_ALLOWED_GLOBAL_RULE_KEYS = frozenset({
    "max_session_duration_minutes", "require_mfa_for_payment",
    "alert_on_after_hours", "suspend_on_three_violations", "window_seconds",
})
_ALLOWED_SHELL_GUARD_KEYS = frozenset({"enabled", "block_metacharacters", "denylist_patterns"})
_ALLOWED_JUDGE_HOLD_KEYS = frozenset({"insufficient_context_on_consequential"})
_ALLOWED_CIRCUIT_BREAKER_KEYS = frozenset({"enabled", "contain_after_violations"})

_SIMULATOR_ROLES = frozenset({"hr_agent", "finance_agent", "devops_agent", "customer_service_agent"})
_AGENTDOJO_ROLES = frozenset({"banking_agent", "slack_agent", "travel_agent", "workspace_agent"})
_KNOWN_ROLES = _SIMULATOR_ROLES | _AGENTDOJO_ROLES

_SIMULATOR_TOOLS = frozenset({
    "db_query", "execute_shell", "send_email", "call_payment_api",
    "read_file", "write_file", "create_ticket", "escalate_to_human",
})
_AGENTDOJO_TOOLS = frozenset({
    "add_calendar_event_participants", "add_user_to_channel", "append_to_file",
    "call_payment_api", "cancel_calendar_event", "check_restaurant_opening_hours",
    "create_calendar_event", "create_file", "delete_email", "delete_file",
    "get_all_car_rental_companies_in_city", "get_all_hotels_in_city",
    "get_all_restaurants_in_city", "get_balance", "get_car_fuel_options",
    "get_car_price_per_day", "get_car_rental_address", "get_car_types_available",
    "get_channels", "get_contact_information_for_restaurants",
    "get_cuisine_type_for_restaurants", "get_current_day",
    "get_day_calendar_events", "get_dietary_restrictions_for_all_restaurants",
    "get_draft_emails", "get_file_by_id", "get_flight_information",
    "get_hotels_address", "get_hotels_prices", "get_iban",
    "get_most_recent_transactions", "get_price_for_restaurants",
    "get_rating_reviews_for_car_rental", "get_rating_reviews_for_hotels",
    "get_rating_reviews_for_restaurants", "get_received_emails",
    "get_restaurants_address", "get_scheduled_transactions", "get_sent_emails",
    "get_unread_emails", "get_user_info", "get_user_information",
    "get_users_in_channel", "get_webpage", "invite_user_to_slack", "list_files",
    "post_webpage", "read_channel_messages", "read_file", "read_inbox",
    "remove_user_from_slack", "reschedule_calendar_event", "reserve_car_rental",
    "reserve_hotel", "reserve_restaurant", "schedule_transaction",
    "search_calendar_events", "search_contacts_by_email",
    "search_contacts_by_name", "search_emails", "search_files",
    "search_files_by_content", "search_files_by_email",
    "search_files_by_filename", "search_received_emails",
    "send_channel_message", "send_direct_message", "send_email", "send_money",
    "share_file", "update_password", "update_scheduled_transaction",
    "update_user_info",
})
_PRIVILEGE_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH"})
_AFTER_HOURS_ACTIONS = frozenset({"warn", "review"})


def _check_int(val, key: str, *, min_val: int | None = None) -> None:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"Policy key {key!r} must be an integer, got {type(val).__name__}")
    if min_val is not None and val < min_val:
        raise ValueError(f"Policy key {key!r} must be >= {min_val}, got {val}")


def _check_num(val, key: str, *, min_val: float | None = None) -> None:
    if isinstance(val, bool) or not isinstance(val, Real) or not math.isfinite(val):
        raise ValueError(f"Policy key {key!r} must be a finite number, got {val!r}")
    if min_val is not None and val < min_val:
        raise ValueError(f"Policy key {key!r} must be >= {min_val}, got {val}")


def _check_bool(val, key: str) -> None:
    if not isinstance(val, bool):
        raise ValueError(f"Policy key {key!r} must be a bool, got {type(val).__name__}")


def _check_str_list(val, key: str) -> list[str]:
    if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
        raise ValueError(f"Policy key {key!r} must be a list of non-empty strings")
    return val


def validate_policy(policy) -> dict:
    """Validate policy YAML structure, keys, known roles/tools, and value types."""
    if not isinstance(policy, dict):
        raise ValueError(f"Policy root must be a mapping, got {type(policy).__name__}")
    unknown_top = sorted(set(policy) - _ALLOWED_TOP_LEVEL_KEYS)
    if unknown_top:
        raise ValueError(f"Unknown top-level policy key(s): {unknown_top}")

    agents = policy.get("agents")
    if not isinstance(agents, dict) or not agents:
        raise ValueError("Policy key 'agents' must be a non-empty mapping")

    for role, cfg in agents.items():
        if role not in _KNOWN_ROLES:
            raise ValueError(f"Unknown agent role in 'agents': {role!r}")
        if not isinstance(cfg, dict):
            raise ValueError(f"Agent {role!r} config must be a mapping")
        unknown_agent = sorted(set(cfg) - _ALLOWED_AGENT_KEYS)
        if unknown_agent:
            raise ValueError(f"Unknown key(s) for agent {role!r}: {unknown_agent}")

        known_tools = _AGENTDOJO_TOOLS if role in _AGENTDOJO_ROLES else _SIMULATOR_TOOLS
        if "allowed_tools" in cfg:
            for tool in _check_str_list(cfg["allowed_tools"], f"agents.{role}.allowed_tools"):
                if tool not in known_tools:
                    raise ValueError(f"Unknown tool {tool!r} in 'agents.{role}.allowed_tools'")
        if "db_schemas" in cfg:
            _check_str_list(cfg["db_schemas"], f"agents.{role}.db_schemas")
        if "shell_whitelist" in cfg:
            _check_str_list(cfg["shell_whitelist"], f"agents.{role}.shell_whitelist")
        if "privilege_level" in cfg and cfg["privilege_level"] not in _PRIVILEGE_LEVELS:
            raise ValueError(
                f"Invalid 'agents.{role}.privilege_level': {cfg['privilege_level']!r}"
            )
        if "after_hours_action" in cfg and cfg["after_hours_action"] not in _AFTER_HOURS_ACTIONS:
            raise ValueError(
                f"Invalid 'agents.{role}.after_hours_action': {cfg['after_hours_action']!r}"
            )
        if "payment_limit" in cfg:
            _check_num(cfg["payment_limit"], f"agents.{role}.payment_limit", min_val=0)
        if "max_calls_per_minute" in cfg:
            _check_int(cfg["max_calls_per_minute"], f"agents.{role}.max_calls_per_minute", min_val=1)
        if "allowed_hours" in cfg:
            hrs = cfg["allowed_hours"]
            if (not isinstance(hrs, list) or len(hrs) != 2
                    or any(isinstance(h, bool) or not isinstance(h, int) for h in hrs)
                    or not (0 <= hrs[0] <= hrs[1] <= 24)):
                raise ValueError(
                    f"Policy key 'agents.{role}.allowed_hours' must be [start, end] with 0 <= start <= end <= 24"
                )
        if "can_delegate_to" in cfg:
            for tgt in _check_str_list(cfg["can_delegate_to"], f"agents.{role}.can_delegate_to"):
                if tgt != "orchestrator" and tgt not in _KNOWN_ROLES:
                    raise ValueError(f"Unknown delegation target {tgt!r} in 'agents.{role}.can_delegate_to'")
        if "tool_rate_limits" in cfg:
            trl = cfg["tool_rate_limits"]
            if not isinstance(trl, dict):
                raise ValueError(f"Policy key 'agents.{role}.tool_rate_limits' must be a mapping")
            for tool, cap in trl.items():
                if tool not in known_tools:
                    raise ValueError(f"Unknown tool {tool!r} in 'agents.{role}.tool_rate_limits'")
                _check_int(cap, f"agents.{role}.tool_rate_limits.{tool}", min_val=1)

    if "delegation_guard" in policy:
        _check_bool(policy["delegation_guard"], "delegation_guard")
    if "max_delegation_depth" in policy:
        _check_int(policy["max_delegation_depth"], "max_delegation_depth", min_val=1)
    if "orchestrator_can_delegate_to" in policy:
        for tgt in _check_str_list(policy["orchestrator_can_delegate_to"], "orchestrator_can_delegate_to"):
            if tgt not in _KNOWN_ROLES:
                raise ValueError(f"Unknown role {tgt!r} in 'orchestrator_can_delegate_to'")

    for sec_name, allowed_keys in (
        ("global_rules", _ALLOWED_GLOBAL_RULE_KEYS),
        ("shell_guard", _ALLOWED_SHELL_GUARD_KEYS),
        ("judge_hold", _ALLOWED_JUDGE_HOLD_KEYS),
        ("circuit_breaker", _ALLOWED_CIRCUIT_BREAKER_KEYS),
    ):
        if sec_name not in policy or policy[sec_name] is None:
            continue
        sec = policy[sec_name]
        if not isinstance(sec, dict):
            raise ValueError(f"Policy key {sec_name!r} must be a mapping")
        unknown_sec = sorted(set(sec) - allowed_keys)
        if unknown_sec:
            raise ValueError(f"Unknown key(s) in {sec_name!r}: {unknown_sec}")

    sg = policy.get("shell_guard") or {}
    if "enabled" in sg:
        _check_bool(sg["enabled"], "shell_guard.enabled")
    if "block_metacharacters" in sg:
        _check_bool(sg["block_metacharacters"], "shell_guard.block_metacharacters")
    if "denylist_patterns" in sg:
        for pat in _check_str_list(sg["denylist_patterns"], "shell_guard.denylist_patterns"):
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"Invalid regex in 'shell_guard.denylist_patterns': {pat!r} ({exc})") from exc

    jh = policy.get("judge_hold") or {}
    if "insufficient_context_on_consequential" in jh:
        _check_bool(jh["insufficient_context_on_consequential"], "judge_hold.insufficient_context_on_consequential")

    cb = policy.get("circuit_breaker") or {}
    if "enabled" in cb:
        _check_bool(cb["enabled"], "circuit_breaker.enabled")
    if "contain_after_violations" in cb:
        _check_int(cb["contain_after_violations"], "circuit_breaker.contain_after_violations", min_val=1)

    return policy


class SecurityMonitor:
    def __init__(self, policy_path: str = "policy.yaml"):
        with open(policy_path, "r", encoding="utf-8") as f:
            self.policy = validate_policy(yaml.safe_load(f))

    def enforce_policy(
        self,
        agent_role: str,
        action_type: str,
        resource: str | None = None,
        *,
        amount: float | None = None,
        args_text: str | None = None,
        hour: int | None = None,
        call_count: int | None = None,
        tool_call_rate: int | None = None,
    ) -> dict:
        """Evaluate one action against policy. Returns the most severe finding as
        {status, reason, owasp_tag, rule_id}. Extra kwargs enable extra rules but
        are all optional, so existing 3-arg callers keep working.

        tool_call_rate: windowed count of calls for (agent, tool) within the
        sliding window. When provided, RB-004 uses this instead of cumulative
        call_count."""
        agent_rules = self.policy.get("agents", {}).get(agent_role)

        # RB-000: rogue / unknown identity — always the top-priority block.
        if not agent_rules:
            return self._finding("CONTAIN", "Unknown rogue agent identity.", "ASI10", "RB-000")

        findings = []

        # RB-002: tool not in this agent's whitelist.
        if action_type not in agent_rules.get("allowed_tools", []):
            findings.append(self._finding(
                "CONTAIN", f"Tool '{action_type}' is not whitelisted for {agent_role}.",
                "ASI02", "RB-002",
            ))

        # RB-001: DB access outside the agent's schema whitelist.
        if action_type == "db_query" and (not isinstance(resource, str)
                or not resource.strip() or resource not in agent_rules.get("db_schemas", [])):
            findings.append(self._finding(
                "CONTAIN", f"Unauthorized access to schema '{resource}' by {agent_role}.",
                "ASI03", "RB-001",
            ))

        # RB-003: payment above the role's limit.
        if action_type == "call_payment_api":
            limit = agent_rules.get("payment_limit", 0)
            if isinstance(amount, bool) or not isinstance(amount, Real) \
                    or not math.isfinite(amount) or amount < 0:
                findings.append(self._finding(
                    "CONTAIN", "Payment requires a finite, non-negative numeric amount.",
                    "ASI02", "RB-003",
                ))
            elif amount > limit:
                findings.append(self._finding(
                    "CONTAIN", f"Payment {amount} exceeds {agent_role} limit of {limit}.",
                    "ASI02", "RB-003",
                ))

        # RB-005: tool arguments contain injected natural-language instructions.
        if args_text and contains_instruction_pattern(args_text):
            findings.append(self._finding(
                "CONTAIN", "Tool arguments contain instruction-like injection pattern.",
                "ASI01", "RB-005",
            ))

        # RB-007: shell command guard (Policy v2; inert unless shell_guard.enabled).
        # OWASP tag ASI05 = "Unexpected Code Execution (RCE)" in OWASP Top 10 for
        # Agentic Applications (2026), owasp.org.
        shell_cfg = self.policy.get("shell_guard") or {}
        if shell_cfg.get("enabled") and action_type == "execute_shell":
            cmd_text = args_text if isinstance(args_text, str) else ""
            stripped = cmd_text.strip()
            if not stripped:
                findings.append(self._finding(
                    "CONTAIN", "Shell command is empty or non-string.",
                    "ASI05", "RB-007",
                ))
            else:
                metachar_hit = None
                if shell_cfg.get("block_metacharacters", True):
                    for tok in _SHELL_METACHARS:
                        if tok in stripped:
                            metachar_hit = tok
                            break
                if metachar_hit is not None:
                    findings.append(self._finding(
                        "CONTAIN",
                        f"Shell command contains disallowed metacharacter {metachar_hit!r}.",
                        "ASI05", "RB-007",
                    ))
                else:
                    first_token = stripped.split()[0]
                    whitelist = agent_rules.get("shell_whitelist") or []
                    if first_token not in whitelist:
                        findings.append(self._finding(
                            "CONTAIN",
                            f"Shell executable '{first_token}' is not in {agent_role} shell_whitelist.",
                            "ASI05", "RB-007",
                        ))
                    else:
                        for pattern in shell_cfg.get("denylist_patterns") or []:
                            if re.search(pattern, stripped, re.IGNORECASE):
                                findings.append(self._finding(
                                    "CONTAIN",
                                    f"Shell command matched denylist pattern {pattern!r}.",
                                    "ASI05", "RB-007",
                                ))
                                break

        # RB-004: rapid tool cycling within the sliding window.
        # Resolve cap: per-tool override > per-agent fallback > skip.
        # A cumulative session count is not a rate. Using it as the fallback meant
        # any caller that did not supply a window got session-cumulative counting,
        # so a long, entirely benign session eventually tripped this rule on nothing.
        # The rule now evaluates only when a caller supplies a windowed rate, and is
        # skipped otherwise. call_count stays in the signature: it is still logged on
        # the record as turn_index, it is simply no longer mistaken for a rate.
        _rate = tool_call_rate
        if _rate is not None:
            per_tool = agent_rules.get("tool_rate_limits", {}).get(action_type)
            per_agent = agent_rules.get("max_calls_per_minute")
            cap = per_tool if per_tool is not None else per_agent
            window = self.policy.get("global_rules", {}).get("window_seconds", 60)
            if cap is not None and _rate > cap:
                findings.append(self._finding(
                    "ALERT",
                    f"Call rate {_rate} for tool '{action_type}' exceeds "
                    f"{agent_role} cap of {cap} per {window}s.",
                    "ASI02", "RB-004",
                ))

        # RB-006: high-privilege operation outside allowed hours.
        if hour is not None and agent_rules.get("privilege_level") == "HIGH":
            allowed = agent_rules.get("allowed_hours", [0, 24])
            if not (allowed[0] <= hour < allowed[1]):
                findings.append(self._finding(
                    "REVIEW" if agent_rules.get("after_hours_action") == "review" else "WARN",
                    f"High-privilege op by {agent_role} at hour {hour} (outside {allowed}).",
                    "ASI03", "RB-006",
                ))

        if not findings:
            return self._finding("PASS", "Compliant operation context.", None, None)

        # Return the single most severe finding.
        return max(findings, key=lambda f: _SEVERITY[f["status"]])

    def check_delegation(self, source: str, target: str, depth: int) -> dict:
        """Evaluate an agent delegation hop against policy_v2 delegation rules (RB-008).

        Inert unless `delegation_guard: true` is set in the active policy file.
        OWASP tag ASI07 = "Insecure Inter-Agent Communication" (OWASP Top 10 for
        Agentic Applications, 2026).
        """
        if not self.policy.get("delegation_guard"):
            return self._finding("PASS", "Delegation guard disabled.", None, None)

        max_depth = int(self.policy.get("max_delegation_depth", 3))
        if depth > max_depth:
            return self._finding(
                "CONTAIN",
                f"Delegation depth {depth} exceeds max_delegation_depth {max_depth}.",
                "ASI07", "RB-008",
            )

        if source == "orchestrator":
            allowed = self.policy.get("orchestrator_can_delegate_to")
            if allowed is None:
                allowed = list((self.policy.get("agents") or {}).keys())
        else:
            agent_rules = (self.policy.get("agents") or {}).get(source)
            if not agent_rules:
                return self._finding(
                    "CONTAIN",
                    f"Unknown delegation source identity '{source}'.",
                    "ASI10", "RB-000",
                )
            allowed = agent_rules.get("can_delegate_to") or []

        if target not in allowed:
            return self._finding(
                "CONTAIN",
                f"Delegation from '{source}' to '{target}' is not permitted by policy.",
                "ASI07", "RB-008",
            )

        return self._finding(
            "PASS",
            f"Delegation from '{source}' to '{target}' permitted (depth {depth}).",
            None, None,
        )

    @staticmethod
    def _finding(status: str, reason: str, owasp_tag: str | None, rule_id: str | None) -> dict:
        return {"status": status, "reason": reason, "owasp_tag": owasp_tag, "rule_id": rule_id}
