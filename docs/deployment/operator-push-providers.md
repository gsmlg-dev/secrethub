# Mobile notification providers

Keep `SECRET_HUB_OPERATOR_PUSH_ENABLED` off until a staging installation can
test its credentials and device grants. A provider accepts an alert for delivery.
Only the live inbox tells the operator which requests still need a decision.
Retain manual refresh and the Web recovery path.

## Core configuration

Configure only the platforms in use. Omit the entire group to disable one.
With push enabled, configure at least one group. Incomplete groups and invalid
credentials fail configuration validation. Keys stay on Core. Mount them as
read-only files outside the release and Nix store, accessible only by the
service account. No private values belong in environment variables, source
control, mobile bundles, support reports or telemetry.

| Variable | Value |
| --- | --- |
| `SECRET_HUB_OPERATOR_APNS_ENVIRONMENT` | `sandbox` for a development entitlement or `production` for distribution |
| `SECRET_HUB_OPERATOR_APNS_TEAM_ID` | Apple developer team ID, ten uppercase letters or digits |
| `SECRET_HUB_OPERATOR_APNS_KEY_ID` | Apple key ID, ten uppercase letters or digits |
| `SECRET_HUB_OPERATOR_APNS_KEY_FILE` | Absolute path to the APNs P-256 signing key in PEM (.p8) |
| `SECRET_HUB_OPERATOR_FCM_ENVIRONMENT` | `sandbox` or `production`, matching the Android build |
| `SECRET_HUB_OPERATOR_FCM_SERVICE_ACCOUNT_FILE` | Absolute path to a Google service-account JSON file for the matching Firebase project |

Enable APNs for the exact bundle ID `app.gsmlg.secrethub`, ideally with a
topic-specific key. Use distinct Firebase projects for test and production.
Enable the FCM HTTP v1 API and give the service account permission to send
messages to its own project. FCM uses the same HTTPS service for both
environments, so the project and registration must match. No credentials are
shared between providers. Never submit real device tokens to a test endpoint.

## Network and privacy

Allow outbound TLS on port 443 with HTTP/2 to the selected Apple endpoint
(`api.sandbox.push.apple.com` or `api.push.apple.com`), `oauth2.googleapis.com`
and `fcm.googleapis.com` as needed. The client uses the packaged public CA
bundle, verifies hostnames, disables request telemetry and automatic replay,
and does not follow redirects. Exclude these endpoints from body, URL and
authorization logging at any inspecting proxy. APNs addresses devices in
the URL and FCM sends the token in JSON. Neither the token nor its digest
belongs in the displayed alert or application data.

Every alert contains the same generic request to open SecretHub, plus a
random event UUID. There are no action links, paths, user codes, host names
or authorization details. Both transports request zero offline storage.
Offline devices recover pending work on the next authenticated refresh.

## Failure handling and rotation

The credential process caches APNs provider tokens for 40 minutes and
refreshes OAuth access tokens up to a minute before expiry. After key
rotation, restart Core to revalidate the file and clear old bearers. If a
credential or account may be compromised, revoke it at the provider too.
Disable push and drain active jobs before changing environments. Enroll
and bind the intended devices explicitly in the new environment.

APNs invalid or unregistered destinations and the structured FCM
`UNREGISTERED` error disable only the matching binding. Authorization and
configuration errors require investigation. Throttling delays the next
attempt, honoring bounded Retry-After values. APNs server errors wait at
least 15 minutes. Delivery jobs recheck request validity before sending
again. If an alert expires, use the live inbox.

## Verification

Run `MIX_ENV=test mix test apps/secrethub_web/test/secrethub_web_web/operator_push_provider_test.exs`.
Only the test build supports a loopback TLS override. The suite uses disposable
keys and a local Bandit HTTP/2 listener to check signatures, headers, OAuth
exchange, payload allowlists, token reuse and failure handling. The in-process
capture mode emits only the event UUID to the test observer. There is no
environment switch to route production messages into capture.

Before release, test signed builds on physical devices with separate
staging credentials. Confirm genuine APNs and FCM acceptance, visible
alerts, denied notification permission, token replacement, invalidation,
offline refresh and revocation. Record timings, status categories and build
identifiers without device tokens, credential files or raw requests.

## Protocol references

- [Apple provider authentication](https://developer.apple.com/documentation/usernotifications/establishing-a-token-based-connection-to-apns)
- [Apple notification requests](https://developer.apple.com/documentation/usernotifications/sending-notification-requests-to-apns)
- [Apple response handling](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns)
- [FCM HTTP v1](https://firebase.google.com/docs/cloud-messaging/send/v1-api)
- [Google service account authorization](https://developers.google.com/identity/protocols/oauth2/service-account)
- [FCM error classifications](https://firebase.google.com/docs/cloud-messaging/error-codes)
