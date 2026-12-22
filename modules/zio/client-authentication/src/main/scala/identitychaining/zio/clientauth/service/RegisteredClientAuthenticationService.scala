package identitychaining.zio.clientauth.service

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{AuthenticatedClient, PresentedCredential}
import identitychaining.clientauth.service.ClientAuthenticationRules
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthError, TokenRequestForm}
import identitychaining.zio.core.service.{KeyResolutionService, ReplayProtectionService, SignatureVerificationService}

/** Authenticates the clients in `repository` with a client secret or `private_key_jwt`, of the methods the config
  * allows.
  *
  * Every failure is the same `invalid_client` to the client, so the answer does not reveal whether a client id exists.
  * A client MUST NOT use more than one method in a request (RFC 6749 section 2.3).
  */
final class RegisteredClientAuthenticationService(
    config: ClientAuthenticationConfig,
    repository: ClientRepository,
    keys: KeyResolutionService,
    replay: ReplayProtectionService
) extends ClientAuthenticationService {

  private val rules = ClientAuthenticationRules(config)

  def methods: List[ClientAuthMethod] = rules.methods

  def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): IO[OAuthError, Option[AuthenticatedClient]] =
    ZIO.fromEither(rules.presented(basic, form)).flatMap(ZIO.foreach(_)(check))

  private def check(presented: PresentedCredential): IO[OAuthError, AuthenticatedClient] = presented match {
    case p: PresentedCredential.Secret          => repository.find(p.id).map(rules.checkSecret(p, _)).absolve
    case p: PresentedCredential.SignedAssertion => checkAssertion(p)
  }

  private def checkAssertion(p: PresentedCredential.SignedAssertion): IO[OAuthError, AuthenticatedClient] =
    for {
      source <- repository.find(p.id).map(rules.keysFor(p, _)).absolve
      _      <- SignatureVerificationService.verify(keys, source, p.jwt).either.map(rules.checkSignature).absolve
      now    <- Clock.instant
      use    <- ZIO.fromEither(rules.checkClaims(p.claims, now))
      first  <- replay.firstUse(ClientAuthenticationRules.replayNamespace(p.id), use.jti, use.acceptedUntil, now)
      client <- ZIO.fromEither(rules.checkFirstUse(p, first))
    } yield client
}

object RegisteredClientAuthenticationService {

  val layer: URLayer[
    ClientAuthenticationConfig & ClientRepository & KeyResolutionService & ReplayProtectionService,
    ClientAuthenticationService
  ] = ZLayer.derive[RegisteredClientAuthenticationService]
}
