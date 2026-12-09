// Company policy for agents calling tools through the gateway.
// Default deny: anything not permitted below is refused.
// Context available on every call:
//   context.user   { id, role, cost_center }   the person the agent acts for
//   context.scopes Set<String>                 what that person granted (already intersected)
//   context.args   { ... }                     the tool arguments (only the fields policies use)

// P1 · Anyone's agent may look up the staff directory (no compensation data).
@id("P1-directory")
permit (principal, action == Action::"call", resource == Tool::"hr.directory_lookup")
when { context.scopes.contains("hr:directory") };

// P2 · Only an HR person's HR agent may read salaries, and only with the sensitive scope.
@id("P2-salary-hr-only")
permit (principal == Agent::"hr-assistant", action == Action::"call", resource == Tool::"hr.get_salary")
when { context.user.role == "hr" && context.scopes.contains("hr:sensitive") };

// P3 · Finance agents may list invoices, but only for the user's own cost center.
@id("P3-invoices-own-cost-center")
permit (principal in Group::"finance-agents", action == Action::"call", resource == Tool::"finance.list_invoices")
when {
  context.scopes.contains("finance:read") &&
  context.args has cost_center && context.args.cost_center == context.user.cost_center
};

// P4 · Only the approvals agent, acting for a finance manager, may approve, and only under $10,000.
@id("P4-approve-under-10k")
permit (principal == Agent::"approvals-agent", action == Action::"call", resource == Tool::"finance.approve_invoice")
when {
  context.user.role == "finance-manager" && context.scopes.contains("finance:write") &&
  context.args has amount && context.args.amount < 10000
};

// P5 · Developer agents may read and search code.
@id("P5-code-read")
permit (principal in Group::"dev-agents", action == Action::"call", resource in ToolSet::"code-read")
when { context.scopes.contains("code:read") };

// P6 · Developer agents may open issues, with the write scope.
@id("P6-code-issue")
permit (principal in Group::"dev-agents", action == Action::"call", resource == Tool::"code.create_issue")
when { context.scopes.contains("code:write") };

// F1 · Belt and braces: no agent touches salaries for a non-HR user, whatever else is permitted.
@id("F1-no-salary-outside-hr")
forbid (principal, action == Action::"call", resource == Tool::"hr.get_salary")
unless { context.user.role == "hr" };

// A1 · Ad-buying agents may change budgets only within the account cap (research pack).
@id("A1-budget-under-cap")
permit (principal in Group::"adbuy-agents", action == Action::"call", resource == Tool::"adbuy.set_daily_budget")
when {
  context.scopes.contains("ads:write") &&
  context.args has daily_budget && context.args.daily_budget <= 2000
};

// U1 · An app that registered itself (OAuth dynamic registration) and that no admin has vetted
// may only read code, even if the user ticked more boxes. Least privilege until someone vouches for it.
@id("U1-unvetted-read-only")
permit (principal in Group::"unvetted-agents", action == Action::"call", resource in ToolSet::"code-read")
when { context.scopes.contains("code:read") };

