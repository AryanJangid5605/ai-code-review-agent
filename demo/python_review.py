"""Static review fixture with a synthetic credential and maintainability issues."""


def badNamingFunction(enabled, available, ready, allowed):
    # FIXME: Replace the temporary configuration.
    password = "fictional-demo-placeholder"
    if enabled:
        if available:
            if ready:
                if allowed:
                    return password
    return None


WTF_CSRF_ENABLED = False
