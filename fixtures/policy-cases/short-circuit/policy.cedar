// `||` stops at the first true operand; an erroring forbid is skipped.
@id("p")
permit (principal, action, resource)
when { context.admin || context.missing.x };

@id("f")
forbid (principal, action, resource)
when { context.block };
