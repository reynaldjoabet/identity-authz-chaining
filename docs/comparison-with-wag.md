# Identity chaining and the Workload Authorization Grant

[RFC 10092][rfc] and the Workload Authorization Grant ([WAG][wag],
draft-carleton-workload-authz-grant-02) end the same way: a JWT signed by someone the AS trusts is
redeemed with the RFC 7523 `jwt-bearer` grant. They answer different questions:

- **RFC 10092:** "This request is for user X from domain A. Let them act in domain B."
- **WAG:** "This is agent Y from platform P, which you have never seen. Give it a token without
  anyone registering it."

A quick way to tell them apart: **"on whose behalf?"** is RFC 10092, **"which agent is this?"**
is WAG.

Both JWTs are **JWT grants** (RFC 7523): signed statements that are traded once at the token
endpoint for an access token, never sent to an API. In RFC 10092, A's AS signs a statement about a
user; in WAG, the platform's Workload Identity Provider signs a statement about an agent. See
[what a JWT grant is](identity-authz-chaining-explained.md#what-a-jwt-grant-is).

## What they share

| | Both |
|---|---|
| Last step | `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `assertion` |
| `aud` | The receiving AS, by issuer id or token endpoint |
| Trust in the signer | Keys configured by hand, or `jwks_uri` from RFC 8414 metadata |
| Refresh tokens | Not issued (RFC 10092: SHOULD NOT; WAG: never) |
| Lifetimes | Short; 60 seconds in RFC 10092's examples, at most 60 seconds for a WAG |
| Claims | The receiving AS may map, drop or narrow them; scope never grows |

## Where they differ

| | RFC 10092 | WAG |
|---|---|---|
| Who `sub` is | A user, acted for | The workload or agent itself |
| Who signs the JWT | Domain A's AS | The platform's Workload Identity Provider |
| How the JWT is obtained | Token Exchange, from a token the client already has | Issued by the platform; no earlier token |
| Does B know the subject beforehand? | Yes: it must identify or map the user, or deny | No: any new agent is accepted |
| Client registration at B | Expected, with client authentication (sections 5.1, 5.5) | None |
| Telling the token apart from others | `aud` restriction; generic type `urn:ietf:params:oauth:token-type:jwt` | Also an explicit `typ: oauth-wag+jwt` |
| Replay | Mitigations only (short-lived, single use, client authentication) | `jti` required, and the AS keeps a replay cache |
| Hops | Any number, one pair of ASes at a time | One |
| Status | RFC, Standards Track | Individual Internet-Draft |

## Using both

An agent acting for a user may need both answers at once: which agent this is, and on whose
behalf it acts. Neither specification says how to present both in one request. Options to
evaluate:

- **The user's grant, naming the agent.** The grant from A carries the user in `sub` and the
  agent in an RFC 8693 `act` claim. One token, but B must trust A to name the agent truthfully.
- **The agent's WAG as client authentication.** The agent authenticates to B with its WAG and
  presents the user's grant as the `assertion`. B checks both signers. No specification defines
  this combination yet.

[rfc]: https://www.rfc-editor.org/rfc/rfc10092.html
[wag]: https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02
