package identitychaining.authorizationserver.config

import identitychaining.core.domain.TokenRequestLimit

/** The `MAX_TOKEN_REQUESTS` setting: how many token requests are answered at the same time. */
object TokenRequestLimitSetting {

  val Default: TokenRequestLimit = TokenRequestLimit(256)

  def parse(s: String): Either[String, TokenRequestLimit] =
    s.toIntOption.flatMap(TokenRequestLimit.option).toRight("Should be a whole number over 0")
}
