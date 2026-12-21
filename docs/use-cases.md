# Use cases

This page has two lists, kept apart on purpose:

- **[Documented use cases](#documented-use-cases-rfc-10092-appendix-a)** are the five that
  [RFC 10092][rfc] itself describes, in Appendix A. They are restated here with diagrams and a
  "who is who" table. Nothing is added to the scenario.
- **[Potential use cases](#potential-use-cases-not-in-the-rfc)** are not in the RFC. They are
  cases where the same flow fits, with what to watch for. Treat them as ideas to check, not as
  what the RFC says.

The flow itself is explained in
[identity-authz-chaining-explained.md](identity-authz-chaining-explained.md). In every diagram
below, "grant" is the short-lived JWT that A's AS issues for B's AS, and B's AS swaps it for its
own access token (see
[what a JWT grant is](identity-authz-chaining-explained.md#what-a-jwt-grant-is)).

## At a glance

| # | Use case | Source | Subject (`sub`) | Domain A | Domain B |
|---|---|---|---|---|---|
| A.1 | Multi-cloud and hybrid | RFC | The user | On-premises | One or more clouds |
| A.2 | CI reaching outside resources | RFC | The build (and who triggered it) | CI system | Registry, test environment |
| A.3 | Partner access to an API | RFC | The user | Partner dashboard | Camera company |
| A.4 | Extending SSO to API access | RFC | The signed-in user | Enterprise IdP | SaaS provider |
| A.5 | Cross-domain API authorization | RFC | The user | User's IdP | Third-party calendar |
| P.1 | B2B SaaS integrations | Potential | The admin who acted | Company's internal tool | SaaS vendor |
| P.2 | Replacing shared API keys | Potential | The real user | Partner A | Partner B |
| P.3 | Service call chains across domains | Potential | The original user | Service 1 | Service 2, then 3 |
| P.4 | Mergers and acquisitions | Potential | The employee | Company 1 | Company 2 |
| P.5 | Open banking and fintech | Potential | The customer | Aggregator | Bank |
| P.6 | Healthcare data exchange | Potential | The clinician | Clinic | Hospital network |
| P.7 | Government and inter-agency | Potential | The officer | Agency 1 | Agency 2 |
| P.8 | AI assistant acting for a user | Potential | The user | Company running the assistant | Partner SaaS |
| P.9 | Agents calling agents across companies | Potential | The original user | Company 1 | Companies 2, 3 |

## Documented use cases (RFC 10092, Appendix A)

### A.1 Preserve user context across multi-cloud and hybrid environments

**From the RFC:** a user uses a service built from on-premises and cloud workloads, separated by
several trust boundaries. Each workload applies its authorization policy using the original
user's context and that of the services in between, wherever it runs, including when a workload
in one trust domain calls a service in another.

```text
┌─ on-premises ──────────┐          ┌─ cloud 1 ──────────────┐          ┌─ cloud 2 ──────────────┐
│                        │          │                        │          │                        │
│ user signs in          │          │ AS of cloud 1          │          │ AS of cloud 2          │
│ workload 1             │ grant    │ workload 2             │ grant    │ workload 3             │
│ AS of on-prem          │─────────►│                        │─────────►│                        │
│                        │          │                        │          │                        │
└────────────────────────┘          └────────────────────────┘          └────────────────────────┘
```

| Role | Here |
|---|---|
| Client | The workload that calls into the next environment |
| Subject token | Its token for the user in its own environment |
| AS of A / AS of B | The AS of each environment |
| Resource | The workload in the next environment |

**Why chaining helps:** every hop still knows the original user, without one identity system
spanning every environment. Each crossing is one more round of the flow
([chaining](identity-authz-chaining-explained.md#7-chaining-across-more-domains)).

### A.2 Continuous integration accessing external resources

**From the RFC:** a CI system uploads artifacts or runs tests against resources protected by
other authorization servers. The build's identity, for example the commit hash and the
repository, should cross the domain boundary with it. This removes standing credentials and
allows fine-grained access control at the resource.

```text
┌─ CI system (A) ──────────┐            ┌─ registry, test env (B) ─┐
│                          │            │                          │
│ build job                │            │ AS of B                  │
│ commit, repository       │ grant      │ artifact registry        │
│ AS of the CI system      │───────────►│ test resources           │
│                          │            │                          │
└──────────────────────────┘            └──────────────────────────┘
```

| Role | Here |
|---|---|
| Client | The build job |
| Subject token | The job's token from the CI system |
| AS of A | The CI system's AS |
| AS of B | The AS protecting the registry or test environment |
| Resource | The artifact registry, or the test resources |

**Why chaining helps:** no long-lived registry password in CI secrets, and the registry can allow
"only builds of this repository" rather than "anyone with the key".

### A.3 API security: partners using a camera API

**From the RFC:** a home-devices company offers a Camera API. Partners embed camera feeds in their
security dashboards. The user has an account with the camera company and is either logged in to
the partner's dashboard or has authorized emergency access. The camera company must check for
itself that each request came from, and was authorized by, a user allowed to see that camera.

```text
┌─ partner dashboard (A) ──┐            ┌─ camera company (B) ─────┐
│                          │            │                          │
│ user logged in, or       │            │ AS of B                  │
│ emergency access         │ grant      │ Camera API: may this     │
│ AS of the partner        │───────────►│ user see this feed?      │
│                          │            │                          │
└──────────────────────────┘            └──────────────────────────┘
```

| Role | Here |
|---|---|
| Client | The partner dashboard's backend |
| Subject token | The user's token at the partner |
| AS of A | The partner's AS |
| AS of B | The camera company's AS |
| Resource | The Camera API |

**Why chaining helps:** the camera company sees which user is asking, not just which partner, and
applies its own rule (may this user see this feed?) on every request.

### A.4 Extend single sign-on to API access

**From the RFC:** a user signed in to an enterprise identity provider (IdP) shouldn't need to sign
in again to each SaaS app that trusts that IdP. The client exchanges the identity assertion it got
from the IdP, an ID Token (OpenID Connect) or a SAML assertion, for a grant, and uses the grant at
the SaaS provider's AS to get an access token. No interactive OAuth flow is needed, provided the
IdP and the SaaS AS trust each other.

```text
┌─ enterprise IdP (A) ─────┐            ┌─ SaaS provider (B) ──────┐
│                          │            │                          │
│ user signed in once      │            │ AS of the SaaS           │
│ ID Token or SAML         │ grant      │ SaaS API                 │
│ IdP issues a grant       │───────────►│ no second sign-in        │
│                          │            │                          │
└──────────────────────────┘            └──────────────────────────┘
```

| Role | Here |
|---|---|
| Client | The enterprise app that calls the SaaS API |
| Subject token | The ID Token or SAML assertion from the IdP |
| AS of A | The enterprise IdP |
| AS of B | The SaaS provider's AS |
| Resource | The SaaS API |

**Why chaining helps:** SSO already covers logging in to web apps; this covers the API calls
behind them, with no browser redirect and no consent screen at each SaaS.

### A.5 Cross-domain API authorization

**From the RFC:** an email client works with arbitrary email servers, with no relationships set
up in advance. It gets an identity assertion (an ID Token or SAML assertion) from an IdP. To use
a separate API, such as a third-party calendar app, it exchanges that assertion for a grant and
uses the grant at the AS the calendar app trusts. If that AS trusts the grant's issuer, the user
doesn't have to do anything more.

```text
┌─ user's IdP (A) ─────────┐            ┌─ calendar app (B) ───────┐
│                          │            │                          │
│ email client             │            │ AS the calendar          │
│ ID Token or SAML         │ grant      │ trusts                   │
│ IdP issues a grant       │───────────►│ calendar API             │
│                          │            │                          │
└──────────────────────────┘            └──────────────────────────┘
```

| Role | Here |
|---|---|
| Client | The email client |
| Subject token | The ID Token or SAML assertion |
| AS of A | The user's IdP |
| AS of B | The AS the calendar app trusts |
| Resource | The calendar API |

**Why chaining helps:** one sign-in reaches the calendar too, without the email client being
registered with every calendar provider.

## Potential use cases (not in the RFC)

None of these is in RFC 10092. Each one follows the same pattern: a client in one domain acts for
a user in another, and the other domain must know who the user is. For each, "watch for" lists
what the RFC leaves to the two parties.

### P.1 B2B SaaS integrations

An internal HR tool (A) creates an employee's account in a payroll SaaS (B), acting as the HR
admin who clicked the button.

- **Instead of:** one integration key shared by the whole HR team.
- **Gain:** the payroll audit log names the admin, and the SaaS applies that admin's rights.
- **Watch for:** the SaaS must be able to map the admin's `sub` to one of its users (section 2.4.2
  says it MUST deny otherwise).

### P.2 Replacing shared API keys between partners

Today partner A calls partner B with one long-lived key for all its users.

- **Instead of:** a key that never expires and says nothing about the user.
- **Gain:** each call carries a token, valid for about a minute, for one real user. B can enforce
  per-user rights and stop one user without breaking the integration.
- **Watch for:** both sides must agree on claim names (section 2.5 leaves the format open).

### P.3 Service call chains across domains

Service 1 (domain A) calls service 2 (domain B), which calls service 3 (domain C), all for the
same user. This is the multi-hop form in
[the explainer](identity-authz-chaining-explained.md#7-chaining-across-more-domains).

- **Gain:** the original user survives every hop, and each AS may narrow the scope.
- **Watch for:** keep one `aud` per grant, as section 2.3.3 recommends, so a grant can't be
  carried past the domain it was made for. Latency adds up: each hop costs two extra requests.

### P.4 Mergers and acquisitions

Two companies keep separate identity providers for years after a merger.

- **Instead of:** merging directories before systems can call each other.
- **Gain:** each side keeps its IdP and its users, and maps names at the border
  (`johndoe@a.example` to `doe.john@b.example`, as in section 2.5).
- **Watch for:** the mapping table is now security-critical. A wrong entry lets one employee act
  as another.

### P.5 Open banking and fintech

An aggregator (A) calls a bank's API (B) for a logged-in customer.

- **Gain:** the bank sees the customer and the scope on each call.
- **Watch for:** this sector has its own rules (customer consent at the bank, sector security
  profiles). Chaining carries identity across; it does not replace the consent those rules
  require.

### P.6 Healthcare data exchange

A clinic's system (A) fetches a patient's records from a hospital network (B) as a named
clinician.

- **Gain:** the hospital's access rules and audit trail see the clinician, not a system account.
- **Watch for:** patient consent and sector rules still apply. Data minimization (section 2.5)
  matters more here than anywhere: send only the claims the hospital needs.

### P.7 Government and inter-agency access

Agency A's case system queries agency B's registry for a named officer.

- **Gain:** neither agency runs the other's identity system, and B's logs name the officer.
- **Watch for:** sender-constrained tokens (section 5.2 and Appendix B.3) are a sensible default
  where the data is sensitive.

### P.8 An AI assistant acting for a user

A company's AI assistant (A) books travel in a partner's travel SaaS (B) for Alice.

```text
┌─ company (A) ────────────┐            ┌─ travel SaaS (B) ────────┐
│                          │            │                          │
│ Alice signs in           │            │ AS of B                  │
│ AI assistant             │ grant      │ maps Alice, checks       │
│ AS of A: grant           │───────────►│ bookings.write           │
│ sub = Alice              │            │ booking API              │
│                          │            │                          │
└──────────────────────────┘            └──────────────────────────┘
```

- **Gain:** the SaaS sees "Alice, scope `bookings.write`", not a shared assistant account, and can
  cap what the assistant may do for her.
- **Watch for:** the RFC has no claim for "which agent is acting". RFC 8693's `act` (actor) claim
  is one way to say it, but carrying it into the grant is a choice the two parties must agree on.
  When the agent acts for itself, with no user, this RFC doesn't fit (see below).

### P.9 Agents calling agents across companies

An agent at company 1 asks an agent at company 2, which calls an API at company 3, all for the
same user.

- **Gain:** the user's identity passes through each hop, and each AS can narrow the scope, so
  the last agent can do less than the first.
- **Watch for:** the same open points as P.3 and P.8: one `aud` per grant, and an agreed way to
  name each agent.

## When chaining is not the right tool

| Situation | Better fit |
|---|---|
| No user: a workload or agent acts for itself | Client credentials, or a Workload Authorization Grant (see [comparison-with-wag.md](comparison-with-wag.md)) |
| B can't identify or map the user | Nothing in this RFC: B's AS MUST deny (section 2.4.2) |
| The user has to consent at B in person | The authorization code flow at B |
| Both services are in the same trust domain | Plain Token Exchange (RFC 8693), with no second AS |
| A long-running job that must keep access for hours | Get a fresh grant from A when needed; B shouldn't issue refresh tokens (section 5.4) |

[rfc]: https://www.rfc-editor.org/rfc/rfc10092.html
