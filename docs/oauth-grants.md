# OAuth grants, and which specifications use JWT grants

A **grant type** is the mechanism a client uses to request an access token from the
authorization server. It specifies what credentials or proof the client presents and what flow it
follows to obtain that token.

The `grant_type` parameter in the token request identifies which mechanism is in use. For example,
a token request with `grant_type=client_credentials` tells the authorization server the client is
authenticating directly with its own credentials, while `grant_type=authorization_code` indicates
the client is exchanging an authorization code obtained through user interaction. The OAuth 2.0
framework ([RFC 6749][rfc6749]) defines the core grant types, and subsequent RFCs extend the
framework with grants for specific scenarios.

As a request parameter, `grant_type` is sent only to the token endpoint. The authorization
endpoint uses a different parameter, `response_type`. The implicit grant shows this clearly: it
never calls the token endpoint, so it has no `grant_type` value at all
([section 1.5](#15-implicit-no-grant_type)).

The **grant** itself is that proof: whatever the client hands the token endpoint to show it may
have an access token. [Section 1](#1-defined-by-oauth-20-itself-rfc-6749) covers the core grant
types; sections [2](#2-extension-grants-registered-at-iana) to [4](#4-proposed-internet-drafts)
cover the extensions.

**Why it is called a grant.** OAuth is a delegated authorization protocol: a resource owner
(usually a user) grants permission to a client application to access their protected resources
without sharing their password. RFC 6749 section 1.3 formally defines an authorization grant as
a credential representing that permission:

> "An authorization grant is a credential representing the resource owner's authorization (to
> access its protected resources) used by the client to obtain an access token."

The name fits some grant types better than others:

| Grant type | Who grants the permission | Is the password shared with the client? |
|---|---|---|
| `authorization_code`, `device_code`, `ciba` | The user, at the authorization server | No: this is the delegation OAuth was built for |
| `jwt-bearer`, `saml2-bearer`, `token-exchange` | A party the authorization server trusts, which signed a statement for the user | No |
| `client_credentials` | Nobody else: RFC 6749 section 1.3.4 says the client is "acting on its own behalf (the client is also the resource owner)", or uses an authorization arranged with the AS beforehand | There is no user |
| `password` | The user, by handing over their password | **Yes**, which is why RFC 9700 says it MUST NOT be used |

This page lists every grant type in use, each with an example request, and then the
specifications built on the JWT grant, the one RFC 10092 uses. For what a JWT grant is, see
[the explainer](identity-authz-chaining-explained.md#what-a-jwt-grant-is).

## 1. Defined by OAuth 2.0 itself (RFC 6749)

| `grant_type` | Section | What the client hands over | Status today |
|---|---|---|---|
| `authorization_code` | 4.1 | A code from the user's browser login and approval | Current; use it with PKCE ([RFC 7636][rfc7636]), as [RFC 9700][rfc9700] requires |
| `refresh_token` | 6 | A refresh token from an earlier response | Current |
| `client_credentials` | 4.4 | Only the client's own credentials: no user | Current |
| `password` | 4.3 | The user's username and password | RFC 9700: MUST NOT be used |
| (implicit) | 4.2 | Nothing: the token comes straight back from the authorization endpoint (`response_type=token`), so there is no `grant_type` value | RFC 9700: SHOULD NOT be used |

### 1.1 `authorization_code`

**Used for:** a user signing in to a web or mobile app through a browser, as in "Sign in with
Google" or "Sign in with GitHub".

First the browser goes to the authorization endpoint, and the user logs in and approves
(RFC 6749 section 4.1.1):

```http
GET /authorize?response_type=code&client_id=s6BhdRkqt3&state=xyz
    &redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb HTTP/1.1
Host: server.example.com
```

The AS redirects back with a `code`, which the client trades at the token endpoint
(RFC 6749 section 4.1.3):

```http
POST /token HTTP/1.1
Host: server.example.com
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=SplxlOBeZQQYbYS6WxSbIA
&redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb
```

With PKCE, the client also sends the secret it committed to in the first request (the parameter
is defined in RFC 7636 section 4.5; the value is from its Appendix B example):

```http
code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

### 1.2 `refresh_token`

**Used for:** keeping a user signed in after the access token expires, without asking them again.

From RFC 6749 section 6:

```http
POST /token HTTP/1.1
Host: server.example.com
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA
```

### 1.3 `client_credentials`

**Used for:** a service calling an API for itself, with no user: a nightly job, a backend
calling another backend.

From RFC 6749 section 4.4.2. The client's id and secret, in the `Authorization` header, are the
whole proof:

```http
POST /token HTTP/1.1
Host: server.example.com
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials
```

### 1.4 `password`

**Used for:** older first-party apps that collect the user's password themselves. RFC 9700 says it
MUST NOT be used: the app sees the password, and the flow can't support MFA or single sign-on.

From RFC 6749 section 4.3.2:

```http
POST /token HTTP/1.1
Host: server.example.com
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW
Content-Type: application/x-www-form-urlencoded

grant_type=password&username=johndoe&password=A3ddj3w
```

### 1.5 Implicit (no `grant_type`)

**Used for:** single-page apps before PKCE existed. RFC 9700 says it SHOULD NOT be used: the token
travels in the URL, where it can leak through history and referrers.

There is no token request. The browser asks for a token directly (RFC 6749 section 4.2.1):

```http
GET /authorize?response_type=token&client_id=s6BhdRkqt3&state=xyz
    &redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb HTTP/1.1
Host: server.example.com
```

and gets it back in the redirect's fragment (section 4.2.2):

```http
HTTP/1.1 302 Found
Location: http://example.com/cb#access_token=2YotnFZFEjr1zCsicMWpAA
          &state=xyz&token_type=example&expires_in=3600
```

## 2. Extension grants registered at IANA

Every grant type beyond RFC 6749's own is an extension grant. RFC 6749 section 4.5 says:

> **4.5. Extension Grants**
>
> The client uses an extension grant type by specifying the grant type using an absolute URI
> (defined by the authorization server) as the value of the "grant_type" parameter of the token
> endpoint, and by adding any additional parameters necessary.

| Words in section 4.5 | What they mean |
|---|---|
| "an absolute URI" | An extension grant type is always a full URI: a URN such as `urn:ietf:params:oauth:grant-type:jwt-bearer`, or a URL such as Auth0's `http://auth0.com/oauth/grant-type/mfa-otp`. Short names like `client_credentials` belong to RFC 6749's own grants. |
| "(defined by the authorization server)" | The authorization server decides which URIs it accepts and what they mean. Specifications publish shared URIs so that different servers agree; a vendor may define its own. |
| "the value of the `grant_type` parameter of the token endpoint" | Extension grants, like all grants, are presented at the token endpoint. |
| "adding any additional parameters necessary" | Each extension brings its own parameters: `assertion`, `device_code`, `subject_token`, `auth_req_id`, `ticket`. |

The response is the ordinary token response or error response (RFC 6749 sections 5.1 and 5.2):
an extension changes what the client presents, not what it gets back.

These are the four extension grant types in the IANA "OAuth URI" registry, the ones published by
IETF specifications:

| `grant_type` | Defined in | What the client hands over |
|---|---|---|
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | [RFC 7523][rfc7523]; [RFC 10070][rfc10070] | **A signed JWT** (`assertion`): the JWT grant |
| `urn:ietf:params:oauth:grant-type:saml2-bearer` | [RFC 7522][rfc7522]; [RFC 10070][rfc10070] | A SAML 2.0 assertion (`assertion`) |
| `urn:ietf:params:oauth:grant-type:device_code` | [RFC 8628][rfc8628] | A device code, approved by the user on another device |
| `urn:ietf:params:oauth:grant-type:token-exchange` | [RFC 8693][rfc8693] | A token it already has (`subject_token`), to get another |

### 2.1 `jwt-bearer`

**Used for:** server-to-server access with a signed statement instead of a secret, such as Google
service accounts. It is also the last step of RFC 10092, ID-JAG and WAG
([section 7](#7-which-specifications-use-jwt-grants)).

From RFC 7523 section 2.1:

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer
&assertion=eyJhbGciOiJFUzI1NiIsImtpZCI6IjE2In0.
eyJpc3Mi[...omitted for brevity...].
J9l-ZhwP[...omitted for brevity...]
```

#### Where the JWT comes from

[RFC 7521][rfc7521], the assertion framework that RFC 7523 builds on, says in section 3:

> "Although this document does not define the processes by which the client obtains the
> assertion (prior to sending it to the authorization server), there are two common patterns
> described below."

| Pattern | Who makes the JWT | What the AS must already trust |
|---|---|---|
| **1. Created by a third party** (Figure 1) | A **security token service** (STS) or "token service": an entity that issues, renews, transforms and validates security tokens. A client asks it for an assertion. | The token service's keys: "a trust relationship (usually manifested in the exchange of some kind of key material) exists between the token service and the relying party" |
| **2. Self-issued** (Figure 2) | **The client itself**, signing the JWT locally with its own key | The client's key. How the client got that key is "beyond the scope of this specification" |

```text
Pattern 1: third party                        Pattern 2: self-issued

client ──► token service: "an assertion"      client: creates and signs the JWT
client ◄── token service: signed JWT                  with its own key
client ──► AS: grant_type=jwt-bearer          client ──► AS: grant_type=jwt-bearer
               assertion=<JWT>                               assertion=<JWT>
```

Where real JWT grants come from:

| Spec or product | Pattern | Who makes the JWT | How the client gets it |
|---|---|---|---|
| RFC 10092 | Third party | Domain A's AS | Token Exchange at A (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`) |
| ID-JAG | Third party | The enterprise IdP | Token Exchange at the IdP, from the user's ID Token |
| WAG | Third party | The platform's Workload Identity Provider | The platform hands it to the agent; the draft leaves how out of scope (a local API or a mounted file, for example) |
| [Google service accounts][google-sa] | Self-issued | The client, signing with the service account's private key (`RS256`) | It builds the JWT itself: `iss` is the service account's email, `aud` is `https://oauth2.googleapis.com/token`, `exp` is at most an hour after `iat`, plus `scope`. `sub` may name a user's email to act for them (domain-wide delegation), which a Workspace super administrator must allow |

The token endpoint sees the same request either way. What differs is whose key signed the JWT,
and so what the AS must have been told to trust beforehand.

### 2.2 `saml2-bearer`

**Used for:** the same as `jwt-bearer`, for organizations whose identity provider issues SAML
assertions.

From RFC 7522 section 2.1:

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Asaml2-bearer&
assertion=PHNhbWxwOl...[omitted for brevity]...ZT4
```

### 2.3 `device_code`

**Used for:** devices with no browser or keyboard (TVs, consoles) and command-line tools, such as
`gh auth login` or `az login --use-device-code`. The user approves on their phone or laptop.

The device first asks for a code (RFC 8628 section 3.1):

```http
POST /device_authorization HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

client_id=1406020730&scope=example_scope
```

It shows the user a short code and a URL, then polls the token endpoint until the user has
approved (section 3.4):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code
&device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS
&client_id=1406020730
```

### 2.4 `token-exchange`

**Used for:** trading one token for another: a service getting a token for the backend it calls
next, cloud workload identity federation (a CI or Kubernetes token traded for a cloud token), and
step 2 of RFC 10092.

From RFC 8693 section 2.3 (Figure 2): a resource server trades the access token it received for
one valid at the backend:

```http
POST /as/token.oauth2 HTTP/1.1
Host: as.example.com
Authorization: Basic cnMwODpsb25nLXNlY3VyZS1yYW5kb20tc2VjcmV0
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&resource=https%3A%2F%2Fbackend.example.com%2Fapi
&subject_token=accVkjcJyb4BWCxGsndESCJQbdFMogUC5PbRDqceLTC
&subject_token_type=
 urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
```

## 3. Defined outside the IETF (not in the IANA registry)

| `grant_type` | Defined in | What the client hands over |
|---|---|---|
| `urn:openid:params:grant-type:ciba` | [OpenID Connect CIBA Core 1.0][ciba] | `auth_req_id`: a request the user approved on their own device |
| `urn:ietf:params:oauth:grant-type:pre-authorized_code` | [OpenID for Verifiable Credential Issuance 1.0][oid4vci] | `pre-authorized_code`: a code the credential issuer handed out in advance (with `tx_code` when the issuer asks for one) |
| `urn:ietf:params:oauth:grant-type:uma-ticket` | [UMA 2.0 Grant for OAuth 2.0][uma] (Kantara) | `ticket`: a permission ticket from the resource server |

The last two use the `urn:ietf:` prefix even though neither is an IETF registration.

### 3.1 `ciba`

**Used for:** approving something on your own phone that was started elsewhere: a call-centre
agent or a shop till asks, and the user taps "approve" in their banking app.

From CIBA Core 1.0 section 10.1. The client authenticates with a JWT client assertion
([section 5](#5-not-grants-though-they-look-like-them)):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aopenid%3Aparams%3Agrant-type%3Aciba&
auth_req_id=1c266114-a1be-4252-8ad1-04986c5b9ac1&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJraWQiOiJsdGFjZXNidyIsImFsZyI6IkVTMjU2In0.ey...
```

### 3.2 `pre-authorized_code`

**Used for:** a digital wallet collecting a credential (a diploma, a driving licence) that the
issuer prepared in advance, for example after the user scanned a QR code.

From OpenID for Verifiable Credential Issuance 1.0 section 6.1.1. `tx_code` is a PIN the user
received separately:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code
&pre-authorized_code=SplxlOBeZQQYbYS6WxSbIA
&tx_code=493536
&authorization_details=%5B%7B%22type%22%3A%20%22openid_credential%22%2C%20%22
    credential_configuration_id%22%3A%20%22UniversityDegreeCredential%22%7D%5D
```

### 3.3 `uma-ticket`

**Used for:** sharing a resource with someone else under the owner's rules (User-Managed Access),
and fine-grained permissions, as in Keycloak's authorization services.

From UMA 2.0 Grant section 3.3.1, the request with no optional parameters:

```http
POST /token HTTP/1.1
Host: as.example.com
Authorization: Basic jwfLG53^sad$#f
...
grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket
&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de
```

## 4. Proposed (Internet-Drafts)

| `grant_type` | Defined in | What the client hands over |
|---|---|---|
| `urn:ietf:params:oauth:grant-type:jwt-dpop` | [draft-parecki-oauth-jwt-dpop-grant-02][jwtdpop] (individual draft, 30 October 2026, aimed at Standards Track) | `assertion`: a JWT grant bound to a key (`cnf.jkt`), plus a `DPoP` header proving the client holds that key |

### 4.1 `jwt-dpop`

**Used for:** JWT grants that must be useless if stolen. Its motivating use case is ID-JAG.

**Why it exists.** A `jwt-bearer` grant is a bearer credential: anyone who steals it can redeem it.
This draft binds the grant to a key, as DPoP ([RFC 9449][rfc9449]) already does for access tokens,
so a stolen grant is useless without the private key. The grant names the key in its `cnf` claim
([RFC 7800][rfc7800]) as a `jkt`, the key's SHA-256 thumbprint. It has to be a new grant type
rather than an extra rule on `jwt-bearer`: an AS that only knows RFC 7523 ignores `cnf` and would
accept the stolen grant anyway.

From the draft's section 4.1: the RFC 7523 request with a different `grant_type` and a `DPoP`
header:

```http
POST /token HTTP/1.1
Host: as.example.net
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6
  [...omitted for brevity...]

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-dpop
&assertion=eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0IiwiYWxnIjoiRVMyNTYi
[...omitted for brevity...]
```

The `DPoP` header is a proof signed with the client's key; the `assertion` carries
`"cnf": {"jkt": "<SHA-256 thumbprint of that key>"}`.

The AS checks (section 5):

1. The DPoP proof is valid (RFC 9449 section 4.3).
2. The JWT passes every RFC 7523 check (sections 3 and 3.1).
3. The JWT has a `cnf` claim holding exactly one `jkt`, and nothing else.
4. The thumbprint of the key in the DPoP proof equals `cnf.jkt`.

The draft also closes the obvious way around it (section 7.1): an AS that supports `jwt-dpop`
rejects a DPoP-bound grant presented as plain `jwt-bearer`. Its motivating use case is ID-JAG,
which allows `jwt-dpop` for a DPoP-bound ID-JAG.

## 5. Not grants, though they look like them

These use the same JWT and SAML formats, but they **authenticate the client**. They are sent as
`client_assertion_type` and `client_assertion`, next to any `grant_type`, and are never a grant
themselves:

| `client_assertion_type` | Defined in |
|---|---|
| `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` | [RFC 7523][rfc7523]; [RFC 10070][rfc10070] |
| `urn:ietf:params:oauth:client-assertion-type:saml2-bearer` | [RFC 7522][rfc7522]; [RFC 10070][rfc10070] |

The difference matters: a JWT **grant** says "this user (or workload) may have a token", while a
JWT **client assertion** says "I am this client". RFC 10070 tightens the client-assertion rules:
`aud` must be the AS's issuer identifier as its only value, and the recommended `typ` is
`client-authentication+jwt`.

### 5.1 JWT client assertion

**Used for:** clients that prove who they are with a private key instead of a shared secret
(`private_key_jwt` in OpenID Connect).

**It works with every grant type that uses the token endpoint.** RFC 7521 section 4.2 defines
assertions as client credentials "as an extension of Section 2.3 of OAuth 2.0", which is the
general way a client authenticates at the token endpoint, whatever the grant. So the two
parameters below can be added to any token request:

| Parameter | Value |
|---|---|
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (RFC 7523 section 2.2) |
| `client_assertion` | A single JWT, signed by the client: "It MUST NOT contain more than one JWT." |
| `client_id` | Optional: "unnecessary for client assertion authentication because the client is identified by the subject of the assertion" (RFC 7521 section 4.2) |

Two rules apply every time:

- **One method per request.** "The client MUST NOT use more than one authentication method in each
  request" (RFC 6749 section 2.3). So the `Authorization: Basic` header of the original examples is
  dropped wherever a client assertion is added.
- **A bad assertion is a client error, not a grant error.** An invalid assertion, or more than one
  authentication method, gets `invalid_client` (RFC 7521 section 4.2.1).

The only grant it can't be used with is implicit, because implicit never reaches the token endpoint
([section 1.5](#15-implicit-no-grant_type)).

**About the examples below.** Three are copied from their specifications (5.1.1, 5.1.3 and 5.1.9).
The others are each grant's own example from sections 1 to 4, with the client authentication
replaced by the two parameters above. The `client_assertion` value is RFC 7523's example JWT,
shortened.

#### 5.1.1 With `authorization_code`

From RFC 7523 section 2.2:

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&
code=n0esc3NRze7LTCu7iYzS6a5acc3f0ogp4&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.2 With `refresh_token`

The RFC 6749 section 6 request ([section 1.2](#12-refresh_token)):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.3 With `client_credentials`

RFC 7521 section 6.2 has this case, "Client Acting on Behalf of Itself": the assertion is the
client's only credential, and `grant_type=client_credentials` says no user is involved. Its
example uses a SAML assertion; with a JWT it is:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

This is the usual replacement for a client secret in machine-to-machine calls.

#### 5.1.4 With `password`

The RFC 6749 section 4.3.2 request ([section 1.4](#14-password)). Possible, but the grant itself
MUST NOT be used (RFC 9700):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=password&username=johndoe&password=A3ddj3w&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.5 With `jwt-bearer`

Two different JWTs in one request: `assertion` is the **grant** ("this user may have a token")
and `client_assertion` is the **client authentication** ("I am this client"). The RFC 7523
section 2.1 request ([section 2.1](#21-jwt-bearer)):

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer
&assertion=eyJhbGciOiJFUzI1NiIsImtpZCI6IjE2In0.eyJpc3Mi[...].J9l-ZhwP[...]
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

This is what RFC 10092 sections 5.1 and 5.5 ask for at domain B: the grant from A, plus the
client authenticating itself to B.

#### 5.1.6 With `saml2-bearer`

A SAML grant with JWT client authentication. The RFC 7522 section 2.1 request
([section 2.2](#22-saml2-bearer)):

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Asaml2-bearer&
assertion=PHNhbWxwOl...[omitted for brevity]...ZT4&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.7 With `device_code`

The RFC 8628 section 3.4 request ([section 2.3](#23-device_code)), for a device that is a
confidential client. Most devices are public clients and send only `client_id`:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code
&device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.8 With `token-exchange`

The RFC 8693 Figure 2 request ([section 2.4](#24-token-exchange)), with the resource server's
`Authorization: Basic` header replaced by a client assertion:

```http
POST /as/token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&resource=https%3A%2F%2Fbackend.example.com%2Fapi
&subject_token=accVkjcJyb4BWCxGsndESCJQbdFMogUC5PbRDqceLTC
&subject_token_type=
 urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

This is step 2 of RFC 10092 when the client authenticates to A's AS with a key (section 5.1).

#### 5.1.9 With `ciba`

CIBA's own example already authenticates this way (CIBA Core 1.0 section 10.1,
[section 3.1](#31-ciba)):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aopenid%3Aparams%3Agrant-type%3Aciba&
auth_req_id=1c266114-a1be-4252-8ad1-04986c5b9ac1&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJraWQiOiJsdGFjZXNidyIsImFsZyI6IkVTMjU2In0.ey...
```

#### 5.1.10 With `pre-authorized_code`

The OpenID for Verifiable Credential Issuance 1.0 section 6.1.1 request
([section 3.2](#32-pre-authorized_code)). Client authentication is optional in this flow: the
specification's own example is "without Client Authentication", and an AS may allow anonymous
access. A wallet that does authenticate adds:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code
&pre-authorized_code=SplxlOBeZQQYbYS6WxSbIA
&tx_code=493536
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.11 With `uma-ticket`

The UMA 2.0 Grant section 3.3.1 request ([section 3.3](#33-uma-ticket)), with its
`Authorization: Basic` header replaced by a client assertion:

```http
POST /token HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket
&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.12 With `jwt-dpop`

The draft's section 4.1 request ([section 4.1](#41-jwt-dpop)). Three proofs in one request: the
`DPoP` header proves the client holds the key the grant is bound to, `assertion` is the grant, and
`client_assertion` authenticates the client:

```http
POST /token HTTP/1.1
Host: as.example.net
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6[...]

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-dpop
&assertion=eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0IiwiYWxnIjoiRVMyNTYi[...]
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3A
client-assertion-type%3Ajwt-bearer&
client_assertion=eyJhbGciOiJSUzI1NiIsImtpZCI6IjIyIn0.eyJpc3Mi[...].cC4hiUPo[...]
```

#### 5.1.13 Not with implicit

There is no token request to add the parameters to: the token comes back from the authorization
endpoint ([section 1.5](#15-implicit-no-grant_type)).

### 5.2 SAML client assertion

**Used for:** clients whose credentials are SAML assertions, typically issued by an organization's
SAML identity provider, instead of a shared secret.

It follows the same rules as [section 5.1](#51-jwt-client-assertion): RFC 7521 section 4.2 makes
any assertion a client credential at the token endpoint, so it works with every grant type that
uses the token endpoint. Only the two parameter values differ (RFC 7522 section 2.2):

| Parameter | Value |
|---|---|
| `client_assertion_type` | `urn:ietf:params:oauth:client-assertion-type:saml2-bearer` |
| `client_assertion` | "a single SAML 2.0 Assertion", base64url-encoded; it SHOULD NOT be line-wrapped or padded with `=` |
| `client_id` | Optional, as in 5.1 |

The same two rules apply: one authentication method per request, and `invalid_client` for a bad
assertion. Two cases are different from 5.1: CIBA (5.2.9) and implicit (5.2.13).

**About the examples below.** Two are copied from their specifications (5.2.1 and 5.2.3). The others
are each grant's own example with its client authentication replaced by the two parameters above.
The `client_assertion` value is RFC 7522's example, shortened.

#### 5.2.1 With `authorization_code`

From RFC 7522 section 2.2:

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&
code=n0esc3NRze7LTCu7iYzS6a5acc3f0ogp4&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.2 With `refresh_token`

The RFC 6749 section 6 request ([section 1.2](#12-refresh_token)):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=tGzv3JOkF0XG5Qx2TlKWIA&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.3 With `client_credentials`

From RFC 7521 section 6.2, "Client Acting on Behalf of Itself", which uses a SAML assertion:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.4 With `password`

The RFC 6749 section 4.3.2 request ([section 1.4](#14-password)). Possible, but the grant itself
MUST NOT be used (RFC 9700):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=password&username=johndoe&password=A3ddj3w&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.5 With `jwt-bearer`

A JWT grant with SAML client authentication: two formats in one request. The RFC 7523
section 2.1 request ([section 2.1](#21-jwt-bearer)):

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer
&assertion=eyJhbGciOiJFUzI1NiIsImtpZCI6IjE2In0.eyJpc3Mi[...].J9l-ZhwP[...]
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.6 With `saml2-bearer`

Two SAML assertions in one request: `assertion` is the grant and `client_assertion` the client
authentication. The RFC 7522 section 2.1 request ([section 2.2](#22-saml2-bearer)):

```http
POST /token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Asaml2-bearer&
assertion=PHNhbWxwOl...[omitted for brevity]...ZT4&
client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.7 With `device_code`

The RFC 8628 section 3.4 request ([section 2.3](#23-device_code)), for a confidential client:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code
&device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.8 With `token-exchange`

The RFC 8693 Figure 2 request ([section 2.4](#24-token-exchange)), with its `Authorization: Basic`
header replaced:

```http
POST /as/token.oauth2 HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&resource=https%3A%2F%2Fbackend.example.com%2Fapi
&subject_token=accVkjcJyb4BWCxGsndESCJQbdFMogUC5PbRDqceLTC
&subject_token_type=
 urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.9 With `ciba`: not defined

CIBA doesn't accept every client authentication method. The client uses the method registered for
it as `token_endpoint_auth_method`, at both the token endpoint and the backchannel authentication
endpoint, and the AS supports the methods in its `token_endpoint_auth_methods_supported`. Those come
from OpenID Connect (`client_secret_basic`, `client_secret_post`, `client_secret_jwt`,
`private_key_jwt`), and none of them is a SAML assertion. Use a JWT client assertion
([section 5.1.9](#519-with-ciba)) instead.

#### 5.2.10 With `pre-authorized_code`

The OpenID for Verifiable Credential Issuance 1.0 section 6.1.1 request
([section 3.2](#32-pre-authorized_code)). Client authentication is optional in this flow (see
[5.1.10](#5110-with-pre-authorized_code)); a client that authenticates with SAML adds:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:pre-authorized_code
&pre-authorized_code=SplxlOBeZQQYbYS6WxSbIA
&tx_code=493536
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.11 With `uma-ticket`

The UMA 2.0 Grant section 3.3.1 request ([section 3.3](#33-uma-ticket)), with its
`Authorization: Basic` header replaced:

```http
POST /token HTTP/1.1
Host: as.example.com
Content-Type: application/x-www-form-urlencoded

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Auma-ticket
&ticket=016f84e8-f9b9-11e0-bd6f-0021cc6004de
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.12 With `jwt-dpop`

The draft's section 4.1 request ([section 4.1](#41-jwt-dpop)), with SAML client authentication:

```http
POST /token HTTP/1.1
Host: as.example.net
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7Imt0eSI6[...]

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-dpop
&assertion=eyJ0eXAiOiJvYXV0aC1pZC1qYWcrand0IiwiYWxnIjoiRVMyNTYi[...]
&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth
%3Aclient-assertion-type%3Asaml2-bearer&
client_assertion=PHNhbW...[omitted for brevity]...ZT
```

#### 5.2.13 Not with implicit

As in [5.1.13](#5113-not-with-implicit): there is no token request.

## 6. Where the JWT grant is defined

### 6.1 Three layers

Three RFCs, each building on the one before:

| Layer | Where | What it says |
|---|---|---|
| 1. Any new grant type | [RFC 6749][rfc6749] section 4.5, Extension Grants | A client uses an extension grant by putting an absolute URI, "defined by the authorization server", in `grant_type` at the token endpoint. Specifications publish shared URIs; vendors may define their own. |
| 2. Assertions as grants | [RFC 7521][rfc7521] section 4.1 | The general shape for any assertion (JWT, SAML or another format): `grant_type` is a URI naming the assertion format, `assertion` holds the assertion, and `scope` is optional. |
| 3. JWTs specifically | [RFC 7523][rfc7523] section 2.1, "Using JWTs as Authorization Grants" | Fixes the value for JWTs: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, with a single JWT in `assertion`. Client authentication is optional. |

So the chain is:

1. RFC 6749 allows new grant types.
2. RFC 7521 says how an assertion becomes a grant.
3. RFC 7523 says "for a JWT, the grant type is `jwt-bearer`".

### 6.2 The checks RFC 7523 defines

RFC 7523 also says how the AS checks the JWT and what it answers when a check fails:

| Section | What it defines |
|---|---|
| 3 | Ten checks. **Required:** `iss`, `sub` and `aud` (naming this AS; the token endpoint URL may be used), an unexpired `exp`, and a valid signature or MAC. **Optional:** `nbf`, `iat`, and `jti` for replay checks. `iss` and `aud` are compared as plain strings. |
| 3.1 | Client authentication is the AS's choice, but credentials that are present MUST be checked. An invalid or expired JWT gets `"error": "invalid_grant"`. |
| 3.2 | For comparison: a JWT used for client authentication that fails gets `invalid_client`. |

### 6.3 Does every JWT grant use `jwt-bearer`?

Almost always, but not necessarily:

| Case | `grant_type` | Why |
|---|---|---|
| A JWT grant bound to a DPoP key ([section 4.1](#41-jwt-dpop)) | `urn:ietf:params:oauth:grant-type:jwt-dpop` | A separate grant type tells the AS that DPoP rules apply. ID-JAG allows it for a DPoP-bound ID-JAG. |
| A JWT used as the input to Token Exchange | `urn:ietf:params:oauth:grant-type:token-exchange` | The JWT is the `subject_token` (type `urn:ietf:params:oauth:token-type:jwt`), not the grant. Step 2 of RFC 10092 is this case. |
| A future specification, or one authorization server's own | Any absolute URI | RFC 6749 section 4.5: the URI is "defined by the authorization server". |

## 7. Which specifications use JWT grants

All of these send `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with the JWT in
`assertion`, unless the table says otherwise. What differs is who signs the JWT, who it is about,
and what extra rules apply.

### 7.1 RFCs

| Specification | Status | Role |
|---|---|---|
| [RFC 7521][rfc7521]: Assertion Framework for OAuth 2.0 | Proposed Standard, 2015; updated by RFC 10070 | The general framework for assertions as grants and as client authentication |
| [RFC 7523][rfc7523]: JWT Profile for OAuth 2.0 Client Authentication and Authorization Grants | Proposed Standard, 2015; updated by RFC 10070 | **Defines the JWT grant** (`jwt-bearer`) and its checks: `iss`, `sub`, `aud`, `exp`, signature |
| [RFC 10070][rfc10070]: Updates to OAuth 2.0 JWT Client Authentication and Assertion-Based Authorization Grants | Proposed Standard, November 2026 | Updates RFCs 7521, 7522, 7523 and 9126. Named alongside RFC 7523 for `jwt-bearer` in the IANA registry |
| [RFC 10092][rfc10092]: OAuth Identity and Authorization Chaining Across Domains | Proposed Standard, December 2026 | **Uses** the JWT grant across trust domains: domain A's AS issues it through Token Exchange, domain B's AS redeems it |

### 7.2 Internet-Drafts

| Specification | Status | Who signs the JWT | `sub` | `typ` | Builds on |
|---|---|---|---|---|---|
| [Identity Assertion JWT Authorization Grant][idjag] (ID-JAG), draft-ietf-oauth-identity-assertion-authz-grant-06 | OAuth working-group draft, 31 October 2026 | The enterprise IdP's AS | The user | `oauth-id-jag+jwt` | RFC 8693 and RFC 7523; "profiling" identity chaining (RFC 10092) |
| [OAuth 2.0 JWT Authorization Grant with DPoP Binding][jwtdpop], draft-parecki-oauth-jwt-dpop-grant-02 | Individual draft, 30 October 2026 | Any JWT grant issuer | Any | Any | RFC 7523 and DPoP ([RFC 9449][rfc9449]); defines the `jwt-dpop` grant type |
| [Workload Authorization Grant][wag] (WAG), draft-carleton-workload-authz-grant-02 | Individual draft, 2 November 2026 | The platform's Workload Identity Provider | The agent or workload | `oauth-wag+jwt` | RFC 7523; no Token Exchange step and no client registration |

### 7.3 How they relate

```text
RFC 7521              assertion framework
└── RFC 7523          the JWT grant (jwt-bearer), updated by RFC 10070
    ├── RFC 10092     chaining across domains: Token Exchange at A, jwt-bearer at B
    │   └── ID-JAG    a profile of RFC 10092 for apps that share one enterprise IdP
    ├── jwt-dpop      the same JWT grant, bound to a DPoP key
    └── WAG           a JWT grant about an agent, from a platform, with no registration
```

**ID-JAG in one line:** the profile of RFC 10092 that is most likely to matter in practice. The
draft calls the pattern Cross-App Access (XAA): one app gets access to another app's API through
the enterprise IdP they both already use for single sign-on. It fixes the details RFC 10092
leaves open, such as the JWT's `typ` and claims. The resource's AS SHOULD require client
authentication, and MUST reject a request with neither client authentication nor a
sender-constrained ID-JAG (`invalid_client`).

### 7.4 Telling JWT grants apart

The specifications on this page all redeem with `jwt-bearer`: RFC 10092, ID-JAG (or `jwt-dpop`)
and WAG. They tell their JWTs apart by the JWT's own `typ` and `aud`, and by who signed it, not by
the grant type:

| Spec | `grant_type` | `typ` |
|---|---|---|
| RFC 10092 | `jwt-bearer` | none required |
| ID-JAG | `jwt-bearer`, or `jwt-dpop` | `oauth-id-jag+jwt` |
| WAG | `jwt-bearer` | `oauth-wag+jwt` |

This is why `typ` matters. An AS that accepts more than one kind of JWT grant at the same token
endpoint sees the same `grant_type` every time. The `typ` header and the trusted issuer are what
tell it which rules to apply.

#### Four different "types"

OAuth uses the word "type" in four places, and only one of them tells the uses of a grant apart:

| Name | Where it lives | Example values | What it tells apart |
|---|---|---|---|
| `grant_type` | Token request parameter | `urn:ietf:params:oauth:grant-type:jwt-bearer` | The **mechanism**. The same for RFC 10092, ID-JAG and WAG, so it can't tell them apart. |
| **`typ`** | **The JWT's header**, inside `assertion` | `oauth-wag+jwt`, `oauth-id-jag+jwt` | **What kind of JWT this is, and so which rules apply.** This is the one that tells the uses apart. |
| Token type identifiers | Token Exchange parameters (`requested_token_type`, `issued_token_type`) | `urn:ietf:params:oauth:token-type:jwt`, `urn:ietf:params:oauth:token-type:id-jag` | What to **request** from Token Exchange. Used when *getting* the JWT, never sent with `jwt-bearer`. |
| `token_type` | Token response | `Bearer`, `N_A`, `DPoP` | How to **use** the token you got back |

#### How an AS tells them apart

Putting the JWT's kind in `typ` is called **explicit typing**, recommended by [RFC 8725][rfc8725]
section 3.11, the JWT best-practices RFC; the ID-JAG draft cites it. An AS that accepts several
kinds of JWT grant at one token endpoint looks at two things:

1. **`typ`**: which rules apply.
2. **`iss`**: which trust relationship the JWT belongs to, and so which keys must have signed it.

| JWT grant | `typ` | `iss` | Rules the AS then applies |
|---|---|---|---|
| WAG | `oauth-wag+jwt` | A registered Workload Identity Provider | `sub` is an agent; `jti` required; no client registration |
| ID-JAG | `oauth-id-jag+jwt` | A trusted enterprise IdP | `sub` is a user; client authentication expected |
| RFC 10092 grant | none required | A trusted partner domain's AS | `sub` must be a user the AS knows or can map |

Neither is enough alone:

- **Not `typ` alone.** Anyone can write `typ: oauth-wag+jwt`. It counts only if `iss` is an issuer
  the AS has registered for that kind, and the signature matches that issuer's keys.
- **Not `iss` alone.** Without `typ`, another JWT from the same issuer, such as an ID Token or a
  JWT access token, could be passed off as a grant. Explicit typing exists to prevent that
  confusion.

RFC 10092 is the awkward case: it requires no `typ`, so an AS tells its grants apart by `iss`
alone, and must refuse any JWT that carries a different kind's `typ`.

#### `grant_type` and `typ` answer different questions

`typ` tells apart different kinds of JWT presented under the same grant type. There are two
separate questions, answered by two separate fields:

| Question | Answered by | Example values |
|---|---|---|
| How is the JWT presented? | `grant_type`, in the request | `jwt-bearer`: as a bearer credential. `jwt-dpop`: bound to a key, with a DPoP proof |
| What is the JWT? | `typ`, in the JWT's header | `oauth-wag+jwt`: a WAG. `oauth-id-jag+jwt`: an ID-JAG. None required: an RFC 10092 grant |

They don't depend on each other, so the same kind of JWT can arrive under either grant type:

| JWT | `grant_type` | `typ` |
|---|---|---|
| WAG | `jwt-bearer` | `oauth-wag+jwt` |
| ID-JAG, bearer | `jwt-bearer` | `oauth-id-jag+jwt` |
| ID-JAG, bound to a DPoP key | `jwt-dpop` | `oauth-id-jag+jwt` (unchanged) |
| RFC 10092 grant | `jwt-bearer` | none required |

So the confusion `typ` prevents happens inside one grant type: an AS receives
`grant_type=jwt-bearer`, and the JWT could be a WAG, an ID-JAG or an RFC 10092 grant. Changing
`grant_type` to `jwt-dpop` changes how the JWT is presented, not what it is.

#### Not only `jwt-bearer`

Telling JWTs apart by `typ` matters wherever a server receives a JWT and must be sure what kind it
is. `jwt-bearer` is the textbook case, because one `grant_type` covers so many specifications, but
the same protection appears all over OAuth:

| Where a JWT arrives | The confusion to avoid | `typ` | How strongly it is asked for |
|---|---|---|---|
| `jwt-bearer` and `jwt-dpop` grants (`assertion`) | One kind of JWT grant accepted as another **under the same `grant_type`**, e.g. an ID-JAG accepted as a WAG | `oauth-wag+jwt`, `oauth-id-jag+jwt` | Required by WAG and ID-JAG |
| Client authentication (`client_assertion`) | A grant JWT accepted as client authentication, or the reverse | `client-authentication+jwt` | Recommended by [RFC 10070][rfc10070] |
| Token Exchange input (`subject_token`) | An access token or an ID-JAG accepted as an ID Token | depends on the token | See the ID-JAG passage below |
| APIs receiving JWT access tokens | An ID Token or a grant used as an access token | `at+jwt` | [RFC 9068][rfc9068]: the type MUST be in `typ`, and SHOULD be written `at+jwt` |
| The `DPoP` header | Another JWT passed off as a proof of possession | `dpop+jwt` | [RFC 9449][rfc9449]: a required header field |
| Security Event Tokens | Any JWT accepted as a security event | `secevent+jwt` | [RFC 8417][rfc8417]: SHOULD |
| Logout Tokens (OpenID Connect back-channel logout) | Any JWT accepted as a logout | `logout+jwt` | ["a best practice"][bclogout]; requiring it breaks older deployments |
| Signed authorization requests | Any JWT accepted as a Request Object | `oauth-authz-req+jwt` | [RFC 9101][rfc9101]: optional; requiring it "would be a good idea for new OAuth deployment profiles" |
| JWT introspection responses | Any JWT accepted as an introspection response | `token-introspection+jwt` | [RFC 9701][rfc9701]: the endpoint sets it |

**When a JWT has no `typ`.** ID Tokens have none, and the ID-JAG draft explains what that costs
when an ID Token arrives as a `subject_token`:

> "Determining that a JWT is an ID Token requires care, because OpenID Connect Core does not
> define an explicit typ header value for ID Tokens, so an ID Token cannot be positively
> identified from its header alone. The IdP MUST reject the request if the subject_token carries
> a typ header that identifies a different type of token [...]"

The IdP then has to recognize its own ID Tokens some other way: a claim it always includes, a key
it uses only for ID Tokens, or an internal record of what it issued. As the draft puts it:
"Explicit typing of JWTs, as recommended in Section 3.11 of [RFC8725], avoids this ambiguity where
an explicit type is defined." RFC 10092 grants are in the same position.

**Where it doesn't apply:**

| Grant | Why no `typ` is needed |
|---|---|
| `authorization_code`, `refresh_token`, `device_code`, CIBA `auth_req_id`, UMA `ticket`, `pre-authorized_code` | These are usually opaque strings the AS issued itself, and it knows what each one is from its own records |
| `client_credentials`, `password` | No token is presented at all |
| `saml2-bearer` and SAML client assertions | No JWT. The same care applies to SAML, though: ID-JAG says the IdP must confirm "that the assertion is one it issued as an authentication assertion for the subject" |

**The rule:** explicit typing matters wherever a JWT from someone else, or one the server can't
otherwise identify, arrives where more than one kind of JWT could be accepted.

[rfc6749]: https://www.rfc-editor.org/rfc/rfc6749.html
[rfc7521]: https://www.rfc-editor.org/rfc/rfc7521.html
[rfc7522]: https://www.rfc-editor.org/rfc/rfc7522.html
[rfc7523]: https://www.rfc-editor.org/rfc/rfc7523.html
[rfc7636]: https://www.rfc-editor.org/rfc/rfc7636.html
[rfc7800]: https://www.rfc-editor.org/rfc/rfc7800.html
[rfc8725]: https://www.rfc-editor.org/rfc/rfc8725.html
[rfc8417]: https://www.rfc-editor.org/rfc/rfc8417.html
[rfc9068]: https://www.rfc-editor.org/rfc/rfc9068.html
[rfc9101]: https://www.rfc-editor.org/rfc/rfc9101.html
[rfc9701]: https://www.rfc-editor.org/rfc/rfc9701.html
[bclogout]: https://openid.net/specs/openid-connect-backchannel-1_0.html
[rfc8628]: https://www.rfc-editor.org/rfc/rfc8628.html
[rfc8693]: https://www.rfc-editor.org/rfc/rfc8693.html
[rfc9449]: https://www.rfc-editor.org/rfc/rfc9449.html
[rfc9700]: https://www.rfc-editor.org/rfc/rfc9700.html
[rfc10070]: https://www.rfc-editor.org/rfc/rfc10070.html
[rfc10092]: https://www.rfc-editor.org/rfc/rfc10092.html
[ciba]: https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html
[oid4vci]: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
[uma]: https://docs.kantarainitiative.org/uma/wg/rec-oauth-uma-grant-2.0.html
[google-sa]: https://developers.google.com/identity/protocols/oauth2/service-account
[idjag]: https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/
[jwtdpop]: https://datatracker.ietf.org/doc/draft-parecki-oauth-jwt-dpop-grant/
[wag]: https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant-02
