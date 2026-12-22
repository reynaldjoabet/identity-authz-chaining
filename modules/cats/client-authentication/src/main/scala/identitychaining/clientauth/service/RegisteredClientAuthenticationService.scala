package identitychaining.clientauth.service

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{AuthenticatedClient, PresentedCredential}
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthError, TokenRequestForm}
import identitychaining.core.service.{KeyResolutionService, ReplayProtectionService, SignatureVerificationService}

/** Authenticates the clients in `repository` with a client secret or `private_key_jwt`, of the methods the config
  * allows.
  *
  * Every failure is the same `invalid_client` to the client, so the answer does not reveal whether a client id exists.
  * A client MUST NOT use more than one method in a request (RFC 6749 section 2.3).
  */
final class RegisteredClientAuthenticationService[F[_]: Sync](
    config: ClientAuthenticationConfig,
    repository: ClientRepository[F],
    keys: KeyResolutionService[F],
    replay: ReplayProtectionService[F]
) extends ClientAuthenticationService[F] {

  private type Result[A] = EitherT[F, OAuthError, A]

  private val rules = ClientAuthenticationRules(config)

  def methods: List[ClientAuthMethod] = rules.methods

  def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, Option[AuthenticatedClient]]] =
    EitherT.fromEither[F](rules.presented(basic, form)).flatMap(_.traverse(check)).value

  private def check(presented: PresentedCredential): Result[AuthenticatedClient] = presented match {
    case p: PresentedCredential.Secret          => EitherT(repository.find(p.id).map(rules.checkSecret(p, _)))
    case p: PresentedCredential.SignedAssertion => checkAssertion(p)
  }

  private def checkAssertion(p: PresentedCredential.SignedAssertion): Result[AuthenticatedClient] =
    for {
      source <- EitherT(repository.find(p.id).map(rules.keysFor(p, _)))
      _      <- EitherT(SignatureVerificationService.verify(keys, source, p.jwt).map(rules.checkSignature))
      now    <- EitherT.liftF(Clock[F].realTimeInstant)
      use    <- EitherT.fromEither[F](rules.checkClaims(p.claims, now))
      first  <- EitherT.liftF(
        replay.firstUse(ClientAuthenticationRules.replayNamespace(p.id), use.jti, use.acceptedUntil, now)
      )
      client <- EitherT.fromEither[F](rules.checkFirstUse(p, first))
    } yield client
}
