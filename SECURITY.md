# Security Policy

## Reporting a vulnerability

Report vulnerabilities in mustbreak itself through [GitHub private vulnerability reporting](https://github.com/dyokto/mustbreak/security/advisories/new). Please do not open a public issue for anything exploitable.

Expect an acknowledgement within 7 days. Confirmed issues are fixed in the next patch release, and the advisory is published once that release is out.

A problem mustbreak finds in someone else's implementation is not a mustbreak vulnerability. Report it to that project through its own security policy.

## Supported versions

Only the latest release receives fixes.

## What mustbreak sends and where

- In `as`, `rs` and `pdp` mode it sends requests only to the target you name (the issuer, resource or PDP URL), to the other URLs the profile names (`wimse.url`, `wimse.next_hop`, `rs.gateway`), and to hosts it lists under `authorize.follow_hosts`. The client secrets, tokens and keys in the profile go to the target and nowhere else, except that the access token for `resource` also goes to the `rs.gateway` URLs. Private keys are only used to sign.
- It runs its own listener (`listen` in the profile) so the target can fetch documents from it. Several cases check whether the target connects to it, so the target has to be able to reach it.
- In `client` mode it serves a hostile resource server, authorization server and OpenID provider on the address you give with `--listen`. Bind it to loopback unless the client under test runs elsewhere.
- `--run` runs the command you give through `sh -c`, once per attempt.
- Nothing is sent anywhere else. There is no telemetry.
