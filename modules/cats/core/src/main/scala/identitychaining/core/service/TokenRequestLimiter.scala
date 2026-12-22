package identitychaining.core.service

import cats.effect.{MonadCancelThrow, Ref}
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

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
final class TokenRequestLimiter[F[_]: MonadCancelThrow] private (active: Ref[F, Int], limit: TokenRequestLimit) {

  def limited(service: GrantTypeService[F]): GrantTypeService[F] = new GrantTypeService[F] {
    type Response = service.Response

    def grantType: GrantType                    = service.grantType
    def responseCodec: JsonValueCodec[Response] = service.responseCodec

    def handle(basic: Option[BasicCredentials], form: TokenRequestForm): F[Either[OAuthError, Response]] =
      MonadCancelThrow[F].bracket(enter) {
        case true  => service.handle(basic, form)
        case false => OAuthError.serverBusy.asLeft[Response].pure[F]
      }(entered => active.update(_ - 1).whenA(entered))
  }

  private val enter: F[Boolean] = active.modify(n => if (n < limit) (n + 1, true) else (n, false))
}

object TokenRequestLimiter {
  def make[F[_]: {MonadCancelThrow, Ref.Make}](limit: TokenRequestLimit): F[TokenRequestLimiter[F]] =
    Ref.of[F, Int](0).map(active => TokenRequestLimiter[F](active, limit))
}
