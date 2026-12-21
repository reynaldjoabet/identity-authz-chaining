package identitychaining

/** The identifiers RFC 10092 uses, all defined by the RFCs it builds on. */
object IdentityChaining {

  /** RFC 8693 section 2.1: the grant type of the exchange at the AS of domain A. */
  inline val TokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

  /** RFC 7523 section 2.1: the grant type of the access token request that presents the JWT authorization grant to the
    * AS of domain B.
    */
  inline val JwtBearerGrantType = "urn:ietf:params:oauth:grant-type:jwt-bearer"

  /** RFC 8693 section 3: the `issued_token_type` of the JWT grant (RFC 10092 section 2.3.3). */
  inline val JwtTokenType = "urn:ietf:params:oauth:token-type:jwt"

  /** RFC 8693 section 3: an access token as `subject_token_type`. */
  inline val AccessTokenType = "urn:ietf:params:oauth:token-type:access_token"

  /** RFC 8693 section 3: an ID Token as `subject_token_type`. */
  inline val IdTokenType = "urn:ietf:params:oauth:token-type:id_token"

  /** RFC 8693 section 2.2.1: the `token_type` of an issued token that is not an access token, such as the JWT grant. */
  inline val NotApplicableTokenType = "N_A"

  /** RFC 7523 section 2.2: the `client_assertion_type` of a JWT client assertion. */
  inline val JwtClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

  /** RFC 10092 section 3: the AS metadata parameter of domain A. */
  inline val RequestedTokenTypesMetadata = "identity_chaining_requested_token_types_supported"
}
