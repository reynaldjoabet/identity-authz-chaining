package identitychaining.oauth

/** How a client proved who it is (RFC 7591 section 2 names). */
enum ClientAuthMethod(val value: String) derives CanEqual {
  case SecretBasic   extends ClientAuthMethod("client_secret_basic")
  case SecretPost    extends ClientAuthMethod("client_secret_post")
  case PrivateKeyJwt extends ClientAuthMethod("private_key_jwt")
}
