# OAuth Identity and Authorization Chaining (RFC 10092), explained

Based on [RFC 10092][rfc], "OAuth Identity and Authorization Chaining Across Domains" (Standards
Track, December 2026). Section numbers below are the RFC's. Where this page adds an example or an
opinion that is not in the RFC, it says so.

## The idea in one sentence

When a request crosses from one trust domain (A) into another (B), the authorization server (AS)
of A issues a short-lived signed JWT that is addressed to B's AS only. B's AS checks it and swaps
it for an access token of its own, so **who the user is and what they were allowed to do** travels
with the request while each domain keeps control of its own tokens.

**Analogy:** A's AS is a passport office and B's AS is a border that has agreed to accept A's
passports. The client gets a passport (the JWT grant) naming the user and valid for one border
only, and B issues its own entry permit (the access token). A's internal ID card (A's access
token) never leaves the country.

## 1. The problem it solves

```text
┌─ Without chaining: the client in A has nothing B accepts ──────────────────────────────┐
│                                                                                        │
│ Client (A) ──► API (B)   with which credential?                                        │
│                                                                                        │
│ - A's access token: made for A's APIs, and B does not trust A's AS to issue tokens     │
│   for B. Sending it to B also hands A's token to B, which could replay it at A.        │
│ - A shared API key: one secret for every user. B can't tell who is acting, can't       │
│   limit one user, and the key never expires.                                           │
│ - Send the user through B's login: needs a browser and a second account at B.          │
│                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
┌─ With chaining: A vouches for the user, B decides ─────────────────────────────────────┐
│                                                                                        │
│ Client (A) ──► AS of A   "give me a grant for AS of B"   ──► JWT grant (60 s)          │
│ Client (A) ──► AS of B   jwt-bearer, assertion = grant   ──► access token for B        │
│ Client (A) ──► API (B)   Bearer <token for B>                                          │
│                                                                                        │
│ B learns who the user is and what A allowed, and applies its own policy.               │
│ A's own token never leaves domain A.                                                   │
│                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

The RFC calls passing identity and authorization context from domain to domain **chaining**
(section 1). It reuses two existing OAuth pieces instead of inventing a new protocol:

| Step | Existing spec | Used for |
|---|---|---|
| Get the grant inside domain A | OAuth 2.0 Token Exchange, [RFC 8693][rfc8693] | Turning the client's token for A into a JWT addressed to B's AS |
| Redeem the grant in domain B | JWT Profile for Authorization Grants, [RFC 7523][rfc7523] | The `jwt-bearer` grant at B's token endpoint |
| Find B's AS | Protected Resource Metadata, [RFC 9728][rfc9728] | `authorization_servers` |
| Find A's keys | Authorization Server Metadata, [RFC 8414][rfc8414] | `jwks_uri` |

## 2. Who is involved

| Role | What it is |
|---|---|
| **Trust domain** | A set of systems that trust one AS. The RFC calls them trust domain A (where the client is) and trust domain B (where the resource is). |
| **Client (in A)** | The app or service that holds a token for the user in A and needs to call B. |
| **AS of A** | Domain A's authorization server. It issued the client's token, knows the user, and issues the JWT grant. |
| **AS of B** | Domain B's authorization server. It trusts A's AS, checks the grant and issues access tokens for B. |
| **Protected resource (in B)** | The API the client wants to call. It only accepts tokens from B's AS. |

### What a JWT grant is

A **JWT grant** is a signed JWT that you trade at an authorization server's token endpoint for an
access token. The full name is "JWT authorization grant", from [RFC 7521][rfc7521] and
[RFC 7523][rfc7523]. In this flow, A's AS issues it (step 3) and B's AS accepts it (step 5).

**What "grant" means in OAuth.** RFC 6749 section 1.3 defines it:

> "An authorization grant is a credential representing the resource owner's authorization (to
> access its protected resources) used by the client to obtain an access token."

In practice, a grant is whatever you hand the token endpoint as proof that you may have an access
token. OAuth has several kinds:

| Grant | What you hand the token endpoint | Where it came from |
|---|---|---|
| Authorization code | `code=abc123` | The user logged in and approved, in a browser |
| Refresh token | `refresh_token=...` | An earlier token response |
| Client credentials | The client's own id and secret | Registration |
| **JWT grant** | `assertion=<signed JWT>` | **Someone the AS trusts signed a statement about the user** |

All of them are traded for an access token. None of them is an access token.

These are the common ones. [oauth-grants.md](oauth-grants.md) lists every grant type, and every
specification that uses JWT grants (RFC 7523, RFC 10070, this RFC, ID-JAG, WAG and others).

**Reading one.** The RFC's example grant ([section 4.4](#44-the-jwt-grant-section-233-figure-3)
shows it in full) is a signed statement from A's AS:

> "I, `https://as.a.example/auth`, vouch that this is `johndoe@a.example`. Only
> `https://as.b.example/auth` may accept this. It is valid for 60 seconds."

B's AS checks the signature against A's keys. If it trusts A, it treats that statement the way it
would treat the user logging in and approving: as grounds to issue its own access token. The
client presents it like this:

```http
POST /auth/token HTTP/1.1
Host: as.b.example
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<the JWT grant>
```

`grant_type` says "my grant is a JWT", and `assertion` is the grant itself. The JWT plays the role
an authorization code plays in the browser flow; it is simply a grant that can travel between
servers, with no browser involved.

**Why it is not an access token:**

| | JWT grant | Access token |
|---|---|---|
| Who it is for (`aud`) | B's **AS** | B's **API** |
| What you do with it | Trade it once at the token endpoint | Send it with each API call |
| Accepted by the API? | No: the `aud` doesn't match | Yes |
| Token Exchange label | `token_type: "N_A"`: not an access token | `token_type: "Bearer"` |

The Token Exchange response puts the grant in a field called `access_token`, because that's the
name RFC 8693 uses for any issued token. That's only the field name; `token_type: "N_A"` says it
is not one.

## 3. The flow

```text
┌──────────────┐          ┌──────────────┐          ┌──────────────┐          ┌──────────────┐
│    Client    │          │   AS of A    │          │   AS of B    │          │   Resource   │
│  (domain A)  │          │  (domain A)  │          │  (domain B)  │          │  (domain B)  │
└───────┬──────┘          └───────┬──────┘          └───────┬──────┘          └───────┬──────┘
        │                         │                         │                         │
══ Once: B's administrator trusts A's AS ═════════════════════════════════════════════════════
        │                         │                         │                         │
        │                         │                         │ admin enters A's        │
        │                         │                         │ issuer and its keys     │
        │                         │                         │ (or its jwks_uri)       │
        │                         │                         │                         │
        │                         │ fetch jwks_uri keys     │                         │
        │                         │◄────────────────────────│                         │
        │                         │                         │                         │
        │                         │ public keys             │                         │
        │                         │────────────────────────►│                         │
        │                         │                         │                         │
══ Every time the client needs B ═════════════════════════════════════════════════════════════
        │                         │                         │                         │
        │ 1 which AS protects you? (RFC 9728 metadata)      │                         │
        │────────────────────────────────────────────────────────────────────────────►│
        │                         │                         │                         │
        │ authorization_servers: [AS of B]                  │                         │
        │◄────────────────────────────────────────────────────────────────────────────│
        │                         │                         │                         │
        │ 2 token exchange        │                         │                         │
        │ (RFC 8693)              │                         │                         │
        │────────────────────────►│                         │                         │
        │                         │                         │                         │
        │ 3 JWT grant             │                         │                         │
        │ aud = AS of B           │                         │                         │
        │◄────────────────────────│                         │                         │
        │                         │                         │                         │
        │ 4 jwt-bearer grant (RFC 7523)                     │                         │
        │ assertion = JWT grant   │                         │                         │
        │──────────────────────────────────────────────────►│                         │
        │                         │                         │                         │
        │                         │                         │ 5 check the grant;      │
        │                         │                         │ map the user            │
        │                         │                         │                         │
        │ 5 access token for B    │                         │                         │
        │ (no refresh token)      │                         │                         │
        │◄──────────────────────────────────────────────────│                         │
        │                         │                         │                         │
        │ 6 call the resource     │                         │                         │
        │ Authorization: Bearer <access token for B>        │                         │
        │────────────────────────────────────────────────────────────────────────────►│
        │                         │                         │                         │
```

The six steps of section 2.1:

1. **Discover B's AS** (section 2.2). The client reads `authorization_servers` from the resource's
   RFC 9728 metadata, uses a static mapping, or finds it some other way.
2. **Token exchange at A** (section 2.3). The client gives A's AS a token it already has and asks
   for a JWT grant for B's AS.
3. **A returns the grant.** This needs a trust relationship set up beforehand, typically B having
   A's public keys.
4. **Present the grant at B** (section 2.4.1), with the RFC 7523 `jwt-bearer` grant type.
5. **B validates the grant and returns an access token.** It finds A's keys from its configuration
   or from the `jwks_uri` in A's RFC 8414 metadata.
6. **Call the resource** with that access token.

## 4. Step by step, with the RFC's own examples

The hosts are the RFC's: `as.a.example` and `as.b.example`. Form bodies are shown decoded for
reading; on the wire they are `application/x-www-form-urlencoded`.

### 4.1 Discover B's AS (section 2.2)

The RFC gives three options, in this order: the `authorization_servers` property of the resource's
[RFC 9728][rfc9728] metadata, a static mapping kept by the client, or "other means".

### 4.2 Token exchange request (section 2.3.1, Figure 2)

```http
POST /auth/token HTTP/1.1
Host: as.a.example
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&resource=https://as.b.example/auth
&subject_token=_RU..D03_Nsfw1_0F7den-SLO6WfIh8YHl.iRq4oJY038Kqr
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
```

| Parameter | Meaning here |
|---|---|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` |
| `subject_token`, `subject_token_type` | The token the client already holds for the user, and its type |
| `resource` | The URI of B's AS |
| `audience` | B's AS by a well-known or logical name |
| `scope` | The scopes wanted in the grant (see [section 5](#5-claims-transcription-section-25)) |

One of `resource` or `audience` is REQUIRED. How the client got its `subject_token` is out of
scope: any normal OAuth flow in A will do.

### 4.3 What A's AS checks (sections 2.3.2, 5.1, 5.3, 2.5)

```text
┌────────────────────────────────────────────────────────┐
│ Token exchange request at the AS of A (step 2)         │
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ client authenticated (section 5.1)                     │ ── no ──► error (RFC 8693 2.2.2)
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ subject_token valid, and this client may use it (5.3)  │ ── no ──► error (RFC 8693 2.2.2)
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ resource or audience names a known, allowed AS of B    │ ── no ──► error (RFC 8693 2.2.2)
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ scope no wider than the subject_token's (2.5)          │ ── no ──► error (RFC 8693 2.2.2)
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ issue the JWT grant: aud = one AS of B, short-lived    │
└────────────────────────────────────────────────────────┘
```

- A request that is invalid, or names a `resource` or `audience` that is unknown or not allowed,
  is denied as RFC 8693 section 2.2.2 says (for an unknown target that is `invalid_target`).
- Section 5.1 points to RFC 9700 for client authentication. Section 5.3 adds that A's AS should
  check the client may use that `subject_token`, so a stolen token can't be turned into a grant
  for another domain. That check doesn't help with public clients.
- A's AS may add, remove or change claims in the grant (section 2.5).

### 4.4 The JWT grant (section 2.3.3, Figure 3)

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache, no-store

{
  "access_token": "eyJhbGciOiJFUzI1NiIsImtpZCI6IjI4MTMzMDgwMDQifQ.eyJpc3MiOi...",
  "token_type": "N_A",
  "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "expires_in": 60
}
```

The `access_token` field holds the grant. That's only Token Exchange's field name: `token_type:
"N_A"` says it is not an access token, and no resource should accept it. Decoded, the RFC's
example is:

```text
header   { "alg": "ES256", "kid": "2813308004" }

payload  { "iss": "https://as.a.example/auth",   signed by A's AS
           "sub": "johndoe@a.example",           the user, as A knows them
           "aud": "https://as.b.example/auth",   only B's AS may accept it
           "iat": 1695287692,
           "exp": 1695287752 }                   60 seconds later
```

- `aud` MUST identify B's AS. This is what stops an access token being accepted as a grant
  (RFC 7523 section 3 item 3; see also RFC 10070 section 4).
- `aud` may list more than one AS if there is trust with each, but limiting it to one is
  RECOMMENDED. Otherwise B's AS could pass the grant on to a third domain.

### 4.5 Present the grant at B (section 2.4.1, Figure 5)

```http
POST /auth/token HTTP/1.1
Host: as.b.example
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=eyJhbGciOiJFUzI1NiIsImtpZCI6IjI4MTMzMDgwMDQifQ.eyJpc3MiOi...
```

The client may name what it wants with `scope`, or with `resource` ([RFC 8707][rfc8707]).

### 4.6 What B's AS checks (section 2.4.2)

```text
┌────────────────────────────────────────────────────────┐
│ jwt-bearer request at the AS of B (step 5)             │
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ signature verifies with a key of a trusted domain      │ ── no ──► invalid_grant
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ iss is that trusted AS                                 │ ── no ──► invalid_grant
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ aud names this AS (token endpoint or issuer id)        │ ── no ──► invalid_grant
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ not expired (exp; iat and nbf if present)              │ ── no ──► invalid_grant
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ sub identifies a user this AS knows (or can map)       │ ── no ──► invalid_grant
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ local policy allows it (partner, scope, resource)      │ ── no ──► invalid_grant
└────────────────────────────┬───────────────────────────┘
                             ▼
┌────────────────────────────────────────────────────────┐
│ issue an access token: short-lived, no refresh token   │
└────────────────────────────────────────────────────────┘
```

- The grant is validated as RFC 7523 sections 3 and 3.1 say. Errors use RFC 7523 section 3.1,
  which means `invalid_grant`; RFC 10092 defines no new error codes.
- `aud` may name B's AS by its token endpoint (RFC 7523 section 3) or by its issuer identifier
  (RFC 8414 section 2).
- B's AS MUST deny the request if it can't identify the subject, and MAY deny it by policy, for
  example when it has no trust relationship with domain A.

### 4.7 The access token (section 2.4.3, Figure 6)

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache, no-store

{
  "access_token": "b./77-.ehs96cFAx~ac00~qG+z8N_x/4.RpL-2Ykc4~",
  "token_type": "Bearer",
  "expires_in": 60
}
```

An ordinary RFC 6749 section 5.1 response. B's AS SHOULD NOT include a refresh token (section 5.4):
the client presents the grant again, or gets a new one from A.

## 5. Claims transcription (section 2.5)

Either AS may add, change or remove claims when it issues the grant or the access token. The RFC
names four reasons:

| Purpose | Example |
|---|---|
| **Transcribing the subject identifier** | A knows the user as `johndoe@a.example`, B as `doe.john@b.example`. |
| **Data minimization** | A leaves out claims B doesn't need, such as an internal employee number. |
| **Controlling scope** | The grant's scope is no wider than the `subject_token`'s, and may be narrower. |
| **Including grant claims in the access token** | B copies claims from the grant into its access token so its resource can use them. |

The RFC does not define how transcribed claims are represented. Two implementations can agree on
the flow and still disagree on claim names, so partners have to agree on them.

## 6. Setting up trust (once per pair of domains)

Before step 3 can work, B's AS has to trust A's AS. The RFC leaves the mechanism open (section 2.1,
steps 3 and 5). Its two examples:

| Option | B's AS holds | Key rotation |
|---|---|---|
| Configuration | A's issuer and its public keys, entered by an administrator | By hand |
| Metadata | A's issuer; it reads `jwks_uri` from A's RFC 8414 metadata | Automatic |

The RFC's example key (Figure 4) is an EC P-256 key with `kid` `2813308004`, the one that signed
the grant above.

## 7. Chaining across more domains

```text
┌─ Chaining across three domains: the same two steps at each boundary ─────────────────┐
│                                                                                      │
│ hop 1   client (A)  ── token exchange at AS of A ──► grant, aud = AS of B            │
│         client (A)  ── jwt-bearer at AS of B     ──► token for service (B)           │
│         client (A)  ── calls service (B)                                             │
│                                                                                      │
│ hop 2   service (B) ── token exchange at AS of B ──► grant, aud = AS of C            │
│         service (B) ── jwt-bearer at AS of C     ──► token for API (C)               │
│         service (B) ── calls API (C)                                                 │
│                                                                                      │
│ Each AS may rename the user, drop claims and narrow the scope, never widen it.       │
│ One aud per grant stops B from passing A's grant on to C (section 2.3.3).            │
│                                                                                      │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

Nothing new is needed for a third domain: whoever holds the token at each boundary repeats steps
2 to 5 with the next pair of ASes.

## 8. Variations (Appendix B)

### 8.1 A resource server in A is the client (B.1)

A service in A that received a request from a user, and must call B to answer it, plays the
client. It needs to be able to find B's AS and reach it, and to authenticate there if B requires
it.

```text
┌────────────────┐        ┌────────────────┐        ┌────────────────┐        ┌────────────────┐
│    AS of A     │        │Resource server │        │    AS of B     │        │    Resource    │
│   (domain A)   │        │in A, as client │        │   (domain B)   │        │   (domain B)   │
└────────┬───────┘        └────────┬───────┘        └────────┬───────┘        └────────┬───────┘
         │                         │                         │                         │
         │                         │ 1 protected resource metadata (RFC 9728)          │
         │                         │──────────────────────────────────────────────────►│
         │                         │                         │                         │
         │                         │ authorization_servers   │                         │
         │                         │◄──────────────────────────────────────────────────│
         │                         │                         │                         │
         │ 2 token exchange        │                         │                         │
         │◄────────────────────────│                         │                         │
         │                         │                         │                         │
         │ 3 JWT grant             │                         │                         │
         │────────────────────────►│                         │                         │
         │                         │                         │                         │
         │                         │ 4 jwt-bearer grant      │                         │
         │                         │────────────────────────►│                         │
         │                         │                         │                         │
         │                         │                         │ 5 grant's claims give   │
         │                         │                         │ user + authz context    │
         │                         │                         │                         │
         │                         │ 5 access token          │                         │
         │                         │◄────────────────────────│                         │
         │                         │                         │                         │
         │                         │ 6 call the resource     │                         │
         │                         │──────────────────────────────────────────────────►│
         │                         │                         │                         │
```

### 8.2 A's AS is the client (B.2)

A's AS does both steps for its clients, first acting as a client to itself to make the grant,
then as a client of B's AS. The RFC's reasons for doing this:

- Clients in A may not know B's ASes, or may not have network access to them.
- B's ASes enforce strict access control on B's resources.
- B's ASes require client authentication, but can't manage clients from outside B. They only have
  to know A's AS.

```text
┌──────────────┐          ┌──────────────┐          ┌──────────────┐          ┌──────────────┐
│    Client    │          │   AS of A    │          │   AS of B    │          │   Resource   │
│  (domain A)  │          │= client of B │          │  (domain B)  │          │  (domain B)  │
└───────┬──────┘          └───────┬──────┘          └───────┬──────┘          └───────┬──────┘
        │                         │                         │                         │
        │ 1 token for a           │                         │                         │
        │ resource in B           │                         │                         │
        │────────────────────────►│                         │                         │
        │                         │                         │                         │
        │                         │ 2 find the AS of B      │                         │
        │                         │ 3 make a JWT grant      │                         │
        │                         │                         │                         │
        │                         │ 4 jwt-bearer grant      │                         │
        │                         │ (+ client auth)         │                         │
        │                         │────────────────────────►│                         │
        │                         │                         │                         │
        │                         │ 5 access token          │                         │
        │                         │◄────────────────────────│                         │
        │                         │                         │                         │
        │ 6 access token          │                         │                         │
        │◄────────────────────────│                         │                         │
        │                         │                         │                         │
        │ 7 call the resource     │                         │                         │
        │────────────────────────────────────────────────────────────────────────────►│
        │                         │                         │                         │
```

Step 1 is not defined by the RFC; a profile of Token Exchange may be used.

### 8.3 Binding the token to the client's key (B.3)

To stop a stolen access token for B being usable by anyone, it can be bound to a key the client
in A holds. When the client itself talks to B (the main flow and B.1), ordinary sender-constraining
works (section 5.2). When A's AS talks to B for it (B.2), A's AS doesn't hold the client's key, so
it passes the key along:

```text
┌──────────────┐          ┌──────────────┐          ┌──────────────┐          ┌──────────────┐
│    Client    │          │   AS of A    │          │   AS of B    │          │   Resource   │
│ holds a key  │          │= client of B │          │  (domain B)  │          │  (domain B)  │
└───────┬──────┘          └───────┬──────┘          └───────┬──────┘          └───────┬──────┘
        │                         │                         │                         │
        │ token request,          │                         │                         │
        │ proves its key          │                         │                         │
        │────────────────────────►│                         │                         │
        │                         │                         │                         │
        │                         │ checks the proof        │                         │
        │                         │                         │                         │
        │                         │ grant with              │                         │
        │                         │ requested_cnf =         │                         │
        │                         │ the client's cnf        │                         │
        │                         │────────────────────────►│                         │
        │                         │                         │                         │
        │                         │ token with cnf          │                         │
        │                         │ = requested_cnf         │                         │
        │                         │◄────────────────────────│                         │
        │                         │                         │                         │
        │ bound token             │                         │                         │
        │◄────────────────────────│                         │                         │
        │                         │                         │                         │
        │ call with a DPoP proof (RFC 9449)                 │                         │
        │ or over mutual TLS (RFC 8705)                     │                         │
        │────────────────────────────────────────────────────────────────────────────►│
        │                         │                         │                         │
```

- A's AS checks the client's proof of possession, then puts the client's `cnf` ([RFC 7800][rfc7800])
  into the grant as `requested_cnf`.
- B's AS puts a matching `cnf` in the access token.
- The client proves the key to B's resource with DPoP ([RFC 9449][rfc9449]) or mutual TLS
  ([RFC 8705][rfc8705]).

## 9. Security and privacy (sections 5 and 6)

| Section | Topic | What it says |
|---|---|---|
| 5.1 | Client authentication | Follow RFC 9700 section 2.5. |
| 5.2 | Sender-constrained tokens | Recommended (RFC 9700), while bearer tokens remain common. |
| 5.3 | Authorized use of the subject token | A's AS should authenticate the client and check it may use the `subject_token`, to limit lateral movement with stolen tokens. Doesn't help with public clients. |
| 5.4 | Refresh tokens | B SHOULD NOT issue refresh tokens for this flow (in line with RFC 7521 section 4.1). Refresh tokens from A are not covered. |
| 5.5 | Replay of the grant | The grant is a bearer token. Keep it short-lived, make it single-use, and have B authenticate the client. Profiles may add more. |
| 6 | Privacy | Points to RFC 8693 and RFC 7523; minimize claims, and align privacy policies across domains. |

## 10. Metadata (section 3)

One new RFC 8414 metadata parameter, for A's AS:

| Parameter | Meaning |
|---|---|
| `identity_chaining_requested_token_types_supported` | OPTIONAL. Token types a client may ask for as `requested_token_type`. An AS may leave some out for information-disclosure reasons, so a type missing from the list doesn't mean it is unsupported. |

## 11. What the RFC leaves open

These are left to implementations or profiles. An implementation has to decide each one:

| Open point | Where |
|---|---|
| How the client got its `subject_token` | 2.3 |
| How B's AS learns A's keys: configuration or `jwks_uri` | 2.1 |
| How transcribed claims are named and formatted | 2.5 |
| Whether `jti` is required and replay is tracked | 5.5 (mitigations only) |
| Grant and token lifetimes | not normative; the examples use 60 seconds |
| How a client asks A's AS to act for it in B.2 | B.2 step 1 |

## References

- [RFC 10092][rfc]: OAuth Identity and Authorization Chaining Across Domains
- [RFC 8693][rfc8693]: OAuth 2.0 Token Exchange
- [RFC 7523][rfc7523]: JWT Profile for OAuth 2.0 Client Authentication and Authorization Grants
- [RFC 7521][rfc7521]: Assertion Framework for OAuth 2.0
- [RFC 10070][rfc10070]: Updates to OAuth 2.0 JWT Client Authentication and Assertion-Based
  Authorization Grants
- [RFC 8414][rfc8414]: OAuth 2.0 Authorization Server Metadata
- [RFC 9728][rfc9728]: OAuth 2.0 Protected Resource Metadata
- [RFC 8707][rfc8707]: Resource Indicators for OAuth 2.0
- [RFC 9700][rfc9700]: Best Current Practice for OAuth 2.0 Security
- [RFC 7800][rfc7800], [RFC 9449][rfc9449], [RFC 8705][rfc8705]: proof of possession, DPoP and
  mutual TLS

[rfc]: https://www.rfc-editor.org/rfc/rfc10092.html
[rfc8693]: https://www.rfc-editor.org/rfc/rfc8693.html
[rfc7523]: https://www.rfc-editor.org/rfc/rfc7523.html
[rfc7521]: https://www.rfc-editor.org/rfc/rfc7521.html
[rfc10070]: https://www.rfc-editor.org/rfc/rfc10070.html
[rfc8414]: https://www.rfc-editor.org/rfc/rfc8414.html
[rfc9728]: https://www.rfc-editor.org/rfc/rfc9728.html
[rfc8707]: https://www.rfc-editor.org/rfc/rfc8707.html
[rfc9700]: https://www.rfc-editor.org/rfc/rfc9700.html
[rfc7800]: https://www.rfc-editor.org/rfc/rfc7800.html
[rfc9449]: https://www.rfc-editor.org/rfc/rfc9449.html
[rfc8705]: https://www.rfc-editor.org/rfc/rfc8705.html
