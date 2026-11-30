// One permit per action, each exercising one expression form.
@id("gt")
permit (principal, action == Action::"gt", resource)
when { context.n > 3 && context.n <= 10 };

@id("contains")
permit (principal, action == Action::"contains", resource)
when { context.tags.contains("a") };

@id("all")
permit (principal, action == Action::"all", resource)
when { context.tags.containsAll(["a", "b"]) };

@id("any")
permit (principal, action == Action::"any", resource)
unless { context.tags.containsAny(["x", "y"]) };

@id("like")
permit (principal, action == Action::"like", resource)
when { context.s like "ag*nt\*" };

@id("if")
permit (principal, action == Action::"if", resource)
when { if context.flag then context.n == 1 else context.n == 2 };

@id("eqtypes")
permit (principal, action == Action::"eqtypes", resource)
when { context.n != "5" && !(context.n == "5") };

@id("neg")
permit (principal, action == Action::"neg", resource)
when { -context.n < 0 };

@id("rec")
permit (principal, action == Action::"rec", resource)
when { context has meta && context["meta"]["level"] >= 2 };

@id("seteq")
permit (principal, action == Action::"seteq", resource)
when { context.set == ["y", "x"] };
