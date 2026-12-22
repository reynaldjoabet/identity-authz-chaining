package identitychaining.core.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import zio.{IO, Ref, UIO, ZIO}

import identitychaining.core.domain.TokenRequestLimit
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}

/** Answers at most `limit` token requests at the same time, over all the services it limits together. One more is
  * refused at once with [[identitychaining.core.domain.oauth.OAuthError.serverBusy]] and does not wait: a queue in
  * front of a server that cannot keep up makes every request slow, and most of its answers come after the client has
  * given up.
  *
  * It counts requests whose body has been read. Clients that send theirs slowly therefore take no places, and neither
  * do the health routes, the metadata and the JWK Set.
  */
final class TokenRequestLimiter private (active: Ref[Int], limit: TokenRequestLimit) {

  def limited(service: GrantTypeService): GrantTypeService = new GrantTypeService {
    type Response = service.Response

    def grantType: GrantType                    = service.grantType
    def responseCodec: JsonValueCodec[Response] = service.responseCodec

    def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[OAuthError, Response] =
      ZIO.acquireReleaseWith(enter)(entered => active.update(_ - 1).when(entered)) { entered =>
        if (entered) service.handle(basic, form) else ZIO.fail(OAuthError.serverBusy)
      }
  }

  private val enter: UIO[Boolean] = active.modify(n => if (n < limit) (true, n + 1) else (false, n))
}

object TokenRequestLimiter {
  def make(limit: TokenRequestLimit): UIO[TokenRequestLimiter] = Ref.make(0).map(TokenRequestLimiter(_, limit))
}
