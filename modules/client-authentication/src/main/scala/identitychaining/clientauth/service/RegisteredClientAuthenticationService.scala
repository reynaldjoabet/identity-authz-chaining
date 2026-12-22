package identitychaining.clientauth.service

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{AuthenticatedClient, RegisteredClient, RegisteredCredential}
import identitychaining.clientauth.service.ports.ClientRepository
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthError, TokenRequestForm}
import identitychaining.core.service.JwtService
import identitychaining.core.service.ports.{KeyResolutionService, ReplayProtectionService}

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

  def methods: List[ClientAuthMethod] = ClientAuthMethod.values.toList.filter(config.methods.contains)

  def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, Option[AuthenticatedClient]]] = {
    val usedBasic = basic.isDefined
    def failed    = OAuthError.invalidClient("client authentication failed", usedBasic)

    val presented = List(
      basic.map(_ => ClientAuthMethod.SecretBasic),
      Option.when(form.has("client_secret"))(ClientAuthMethod.SecretPost),
      Option.when(form.has("client_assertion") || form.has("client_assertion_type"))(
        ClientAuthMethod.PrivateKeyJwt
      )
    ).flatten

    val flow: Result[Option[AuthenticatedClient]] = for {
      formId <- EitherT.fromEither[F](form.optional("client_id"))
      result <- presented match {
        case Nil         => EitherT.rightT[F, OAuthError](Option.empty[AuthenticatedClient])
        case _ :: _ :: _ =>
          EitherT.leftT[F, Option[AuthenticatedClient]](
            OAuthError.invalidRequest("the client used more than one authentication method")
          )
        case method :: Nil if !config.methods.contains(method) =>
          EitherT.leftT[F, Option[AuthenticatedClient]](
            OAuthError.invalidClient(s"${method.value} is not supported", usedBasic)
          )
        case method :: Nil =>
          val checked: Result[AuthenticatedClient] = method match {
            case ClientAuthMethod.SecretBasic   => secretBasic(basic, formId, failed)
            case ClientAuthMethod.SecretPost    => secretPost(form, formId, failed)
            case ClientAuthMethod.PrivateKeyJwt => privateKeyJwt(form, formId, failed)
          }
          checked.map(Option(_))
      }
    } yield result
    flow.value
  }

  private def secretBasic(
      basic: Option[BasicCredentials],
      formId: Option[String],
      failed: OAuthError
  ): Result[AuthenticatedClient] =
    for {
      creds <- EitherT.fromOption[F](basic, failed)
      _     <- EitherT.cond[F](
        formId.forall(_ == creds.username),
        (),
        OAuthError.invalidRequest("client_id differs from the Authorization header")
      )
      _ <- checkSecret(creds.username, creds.password, viaPost = false, failed)
    } yield AuthenticatedClient(ClientId.assume(creds.username), ClientAuthMethod.SecretBasic)

  private def secretPost(
      form: TokenRequestForm,
      formId: Option[String],
      failed: OAuthError
  ): Result[AuthenticatedClient] =
    for {
      id     <- EitherT.fromOption[F](formId, OAuthError.invalidRequest("client_secret needs client_id"))
      secret <- EitherT.fromEither[F](form.required("client_secret"))
      _      <- checkSecret(id, secret, viaPost = true, failed)
    } yield AuthenticatedClient(ClientId.assume(id), ClientAuthMethod.SecretPost)

  /** The id is only used once it names a registered client, so `assume` above is safe. */
  private def checkSecret(id: String, secret: String, viaPost: Boolean, failed: OAuthError): Result[Unit] =
    EitherT(find(id).map { registered =>
      (registered.map(_.credential), ClientSecret.either(secret).toOption) match {
        case (Some(RegisteredCredential.Secret(hash, allowPost)), Some(s))
            if (!viaPost || allowPost) && hash.matches(s) =>
          Right(())
        case _ => Left(failed)
      }
    })

  /** None for an id that is not well formed, which no client can have. */
  private def find(id: String): F[Option[RegisteredClient]] =
    ClientId.option(id).flatTraverse(repository.find)

  /** RFC 7523 section 3 for client assertions, with RFC 7521 section 4.2 and RFC 10070. */
  private def privateKeyJwt(
      form: TokenRequestForm,
      formId: Option[String],
      failed: OAuthError
  ): Result[AuthenticatedClient] =
    for {
      now  <- EitherT.liftF(Clock[F].realTimeInstant)
      kind <- EitherT.fromEither[F](form.required("client_assertion_type"))
      _    <- EitherT.cond[F](
        kind == ClientAuthMethod.JwtClientAssertionType,
        (),
        OAuthError.invalidRequest(s"unsupported client_assertion_type $kind")
      )
      raw        <- EitherT.fromEither[F](form.required("client_assertion"))
      (jwt, c)   <- EitherT.fromEither[F](JwtService.parse(raw, config.maxAssertionBytes).leftMap(_ => failed))
      registered <- clientOf(c, formId, failed)
      source     <- EitherT.fromEither[F](registered.credential match {
        case RegisteredCredential.PrivateKeyJwt(source) => Right(source)
        case RegisteredCredential.Secret(_, _)          => Left(failed)
      })
      _          <- EitherT.cond[F](ClientAssertionType.accepts(jwt.getHeader), (), failed)
      _          <- EitherT.cond[F](config.allowedAlgorithms.contains(jwt.getHeader.getAlgorithm), (), failed)
      _          <- verify(jwt, source, failed)
      (jti, exp) <- EitherT.fromEither[F](checkClaims(c, now, failed))
      fresh      <- EitherT.liftF(
        replay.firstUse(s"client:${registered.id}", jti, exp.plusMillis(config.clockSkew.toMillis), now)
      )
      _ <- EitherT.cond[F](fresh, (), failed)
    } yield AuthenticatedClient(registered.id, ClientAuthMethod.PrivateKeyJwt)

  /** `iss` and `sub` MUST both be the client id, and `client_id`, if sent, the same (RFC 7523 section 3, RFC 7521
    * section 4.2).
    */
  private def clientOf(
      c: JWTClaimsSet,
      formId: Option[String],
      failed: OAuthError
  ): Result[RegisteredClient] = {
    val iss = Option(c.getIssuer)
    for {
      _ <- EitherT.cond[F](iss.isDefined && iss == Option(c.getSubject), (), failed)
      _ <- EitherT.cond[F](
        formId.forall(iss.contains),
        (),
        OAuthError.invalidRequest("client_id differs from the client assertion")
      )
      reg <- EitherT.fromOptionF(iss.flatTraverse(find), failed)
    } yield reg
  }

  private def verify(jwt: SignedJWT, source: KeySource, failed: OAuthError): Result[Unit] = {
    def unavailable(e: String) = OAuthError.keysUnavailable(s"keys of the client unavailable: $e", config.retryAfter)
    EitherT(keys.keysFor(source)).leftMap(unavailable).flatMap { set =>
      JwtService.verify(jwt, set) match {
        case Some(ok) => EitherT.cond[F](ok, (), failed)
        case None     =>
          EitherT(keys.refresh(source)).leftMap(unavailable).flatMap { fresh =>
            EitherT.cond[F](JwtService.verify(jwt, fresh).contains(true), (), failed)
          }
      }
    }
  }

  private def checkClaims(
      c: JWTClaimsSet,
      now: Instant,
      failed: OAuthError
  ): Either[OAuthError, (jti: JwtId, expiresAt: Instant)] =
    for {
      _ <- JwtService.audiences(c) match {
        case aud :: Nil if aud == config.issuer                                              => Right(())
        case aud :: Nil if config.acceptTokenEndpointAudience && aud == config.tokenEndpoint => Right(())
        case _                                                                               => Left(failed)
      }
      times <- JwtService.checkTimes(c, now, config.clockSkew).leftMap(_ => failed)
      exp = times.expiresAt
      // Without iat, the lifetime is counted from now.
      _ <- Either.cond(
        !exp.isAfter(times.issuedAt.getOrElse(now).plusMillis(config.maxAssertionLifetime.toMillis)),
        (),
        failed
      )
      jti <- JwtId.either(Option(c.getJWTID).getOrElse("")).leftMap(_ => failed)
    } yield (jti = jti, expiresAt = exp)

  /** RFC 10070 gives client assertions the type `client-authentication+jwt`; older clients send none or `JWT`. */
  private object ClientAssertionType {
    private val explicit                                      = ExpectedJwtType.Explicit("client-authentication+jwt")
    def accepts(header: com.nimbusds.jose.JWSHeader): Boolean =
      explicit.accepts(header) || ExpectedJwtType.Untyped.accepts(header)
  }
}
