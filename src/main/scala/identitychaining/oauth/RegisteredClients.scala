package identitychaining.oauth

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant

import identitychaining.IdentityChaining
import identitychaining.jwt.{ExpectedJwtType, Jose}
import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*

/** Authenticates the clients registered with this AS, with a client secret or `private_key_jwt`.
  *
  * Every failure is the same `invalid_client` to the client, so the answer does not reveal whether a client id exists.
  * A client MUST NOT use more than one method in a request (RFC 6749 section 2.3).
  */
final class RegisteredClients[F[_]: Sync](
    config: ClientAuthenticationConfig,
    clients: Map[ClientId, RegisteredClient],
    keys: KeyResolver[F],
    replay: ReplayGuard[F]
) extends ClientAuthenticator[F] {

  private type Result[A] = EitherT[F, OAuthError, A]

  def methods: List[TokenEndpointAuthMethod] = {
    val used = clients.values.toList.flatMap(_.credential match {
      case RegisteredCredential.Secret(_, post) =>
        TokenEndpointAuthMethod.SecretBasic :: (if (post) List(TokenEndpointAuthMethod.SecretPost) else Nil)
      case RegisteredCredential.PrivateKeyJwt(_) => List(TokenEndpointAuthMethod.PrivateKeyJwt)
    })
    TokenEndpointAuthMethod.values.toList.filter(used.contains)
  }

  def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, Option[AuthenticatedClient]]] = {
    val usedBasic = basic.isDefined
    def failed    = OAuthError.invalidClient("client authentication failed", usedBasic)

    val presented = List(
      basic.map(_ => TokenEndpointAuthMethod.SecretBasic),
      Option.when(form.has("client_secret"))(TokenEndpointAuthMethod.SecretPost),
      Option.when(form.has("client_assertion") || form.has("client_assertion_type"))(
        TokenEndpointAuthMethod.PrivateKeyJwt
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
        case method :: Nil =>
          val checked: Result[AuthenticatedClient] = method match {
            case TokenEndpointAuthMethod.SecretBasic   => EitherT.fromEither[F](secretBasic(basic, formId, failed))
            case TokenEndpointAuthMethod.SecretPost    => EitherT.fromEither[F](secretPost(form, formId, failed))
            case TokenEndpointAuthMethod.PrivateKeyJwt => privateKeyJwt(form, formId, failed)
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
  ): Either[OAuthError, AuthenticatedClient] =
    for {
      creds <- basic.toRight(failed)
      _     <- Either.cond(
        formId.forall(_ == creds.username),
        (),
        OAuthError.invalidRequest("client_id differs from the Authorization header")
      )
      _ <- checkSecret(creds.username, creds.password, viaPost = false, failed)
    } yield AuthenticatedClient(ClientId.assume(creds.username), TokenEndpointAuthMethod.SecretBasic)

  private def secretPost(
      form: TokenRequestForm,
      formId: Option[String],
      failed: OAuthError
  ): Either[OAuthError, AuthenticatedClient] =
    for {
      id     <- formId.toRight(OAuthError.invalidRequest("client_secret needs client_id"))
      secret <- form.required("client_secret")
      _      <- checkSecret(id, secret, viaPost = true, failed)
    } yield AuthenticatedClient(ClientId.assume(id), TokenEndpointAuthMethod.SecretPost)

  /** The id is only used once it names a registered client, so `assume` above is safe. */
  private def checkSecret(id: String, secret: String, viaPost: Boolean, failed: OAuthError): Either[OAuthError, Unit] =
    (ClientId.option(id).flatMap(clients.get).map(_.credential), ClientSecret.either(secret).toOption) match {
      case (Some(RegisteredCredential.Secret(hash, allowPost)), Some(s))
          if (!viaPost || allowPost) && hash.matches(s) =>
        Right(())
      case _ => Left(failed)
    }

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
        kind == IdentityChaining.JwtClientAssertionType,
        (),
        OAuthError.invalidRequest(s"unsupported client_assertion_type $kind")
      )
      raw        <- EitherT.fromEither[F](form.required("client_assertion"))
      (jwt, c)   <- EitherT.fromEither[F](Jose.parse(raw, config.maxAssertionBytes).leftMap(_ => failed))
      registered <- EitherT.fromEither[F](clientOf(c, formId, failed))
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
    } yield AuthenticatedClient(registered.id, TokenEndpointAuthMethod.PrivateKeyJwt)

  /** `iss` and `sub` MUST both be the client id, and `client_id`, if sent, the same (RFC 7523 section 3, RFC 7521
    * section 4.2).
    */
  private def clientOf(
      c: JWTClaimsSet,
      formId: Option[String],
      failed: OAuthError
  ): Either[OAuthError, RegisteredClient] = {
    val iss = Option(c.getIssuer)
    for {
      _ <- Either.cond(iss.isDefined && iss == Option(c.getSubject), (), failed)
      _ <- Either.cond(
        formId.forall(iss.contains),
        (),
        OAuthError.invalidRequest("client_id differs from the client assertion")
      )
      reg <- iss.flatMap(ClientId.option).flatMap(clients.get).toRight(failed)
    } yield reg
  }

  private def verify(jwt: SignedJWT, source: KeySource, failed: OAuthError): Result[Unit] = {
    def unavailable(e: String) = OAuthError.keysUnavailable(s"keys of the client unavailable: $e", config.retryAfter)
    EitherT(keys.keysFor(source)).leftMap(unavailable).flatMap { set =>
      Jose.verify(jwt, set) match {
        case Some(ok) => EitherT.cond[F](ok, (), failed)
        case None     =>
          EitherT(keys.refresh(source)).leftMap(unavailable).flatMap { fresh =>
            EitherT.cond[F](Jose.verify(jwt, fresh).contains(true), (), failed)
          }
      }
    }
  }

  private def checkClaims(c: JWTClaimsSet, now: Instant, failed: OAuthError): Either[OAuthError, (JwtId, Instant)] = {
    val skew = config.clockSkew.toMillis
    for {
      _ <- Jose.audiences(c) match {
        case aud :: Nil if aud == config.issuer                                              => Right(())
        case aud :: Nil if config.acceptTokenEndpointAudience && aud == config.tokenEndpoint => Right(())
        case _                                                                               => Left(failed)
      }
      exp <- Option(c.getExpirationTime).map(_.toInstant).toRight(failed)
      _   <- Either.cond(now.isBefore(exp.plusMillis(skew)), (), failed)
      iat = Option(c.getIssueTime).map(_.toInstant)
      _ <- Either.cond(iat.forall(!_.isAfter(now.plusMillis(skew))), (), failed)
      // Without iat, the lifetime is counted from now.
      _   <- Either.cond(!exp.isAfter(iat.getOrElse(now).plusMillis(config.maxAssertionLifetime.toMillis)), (), failed)
      _   <- Either.cond(Option(c.getNotBeforeTime).forall(!_.toInstant.isAfter(now.plusMillis(skew))), (), failed)
      jti <- JwtId.either(Option(c.getJWTID).getOrElse("")).leftMap(_ => failed)
    } yield (jti, exp)
  }

  /** RFC 10070 gives client assertions the type `client-authentication+jwt`; older clients send none or `JWT`. */
  private object ClientAssertionType {
    private val explicit                                      = ExpectedJwtType.Explicit("client-authentication+jwt")
    def accepts(header: com.nimbusds.jose.JWSHeader): Boolean =
      explicit.accepts(header) || ExpectedJwtType.Untyped.accepts(header)
  }
}

object RegisteredClients {

  /** Refuses two registrations with the same id. */
  def of[F[_]: Sync](
      config: ClientAuthenticationConfig,
      clients: List[RegisteredClient],
      keys: KeyResolver[F],
      replay: ReplayGuard[F]
  ): Either[String, RegisteredClients[F]] = {
    val dupes = clients.groupBy(_.id).collect { case (id, rs) if rs.sizeIs > 1 => id }
    Either.cond(
      dupes.isEmpty,
      new RegisteredClients[F](config, clients.map(c => c.id -> c).toMap, keys, replay),
      s"client ids registered more than once: ${dupes.toList.sorted[String].mkString(", ")}"
    )
  }
}
