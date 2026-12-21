package identitychaining.oauth

/** How a client proved who it is (RFC 7591 section 2 names). */
enum TokenEndpointAuthMethod(val value: String) derives CanEqual {
  case SecretBasic   extends TokenEndpointAuthMethod("client_secret_basic")
  case SecretPost    extends TokenEndpointAuthMethod("client_secret_post")
  case PrivateKeyJwt extends TokenEndpointAuthMethod("private_key_jwt")
}
