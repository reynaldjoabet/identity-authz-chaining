package identitychaining.clientauth.service

import com.nimbusds.jose.JWSHeader
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{
  AuthenticatedClient,
  PresentedCredential,
  RegisteredClient,
  RegisteredCredential
}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthError, TokenRequestForm}
import identitychaining.core.service.JwtService

/** How registered clients authenticate, step by step. The `RegisteredClientAuthenticationService` of each effect
  * library calls the steps in the order they are written here, and does the lookups in between.
  *
  * Every failure is the same `invalid_client` to the client, so the answer does not reveal whether a client id exists.
  */
private[identitychaining] final class ClientAuthenticationRules(config: ClientAuthenticationConfig) {
  import ClientAuthenticationRules.*

  /** In the enum's order. */
  def methods: List[ClientAuthMethod] = ClientAuthMethod.values.toList.filter(config.methods.contains)

  /** The credential the request carries, or None if it carries none. A client MUST NOT use more than one method in a
    * request (RFC 6749 section 2.3).
    */
  def presented(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): Either[OAuthError, Option[PresentedCredential]] = {
    val found = List(
      basic.map(_ => ClientAuthMethod.SecretBasic),
      Option.when(form.has("client_secret"))(ClientAuthMethod.SecretPost),
      Option.when(form.has("client_assertion") || form.has("client_assertion_type"))(ClientAuthMethod.PrivateKeyJwt)
    ).flatten

    form.optional("client_id").flatMap { formId =>
      found match {
        case Nil         => Right(None)
        case _ :: _ :: _ =>
          Left(OAuthError.invalidRequest("the client used more than one authentication method"))
        case method :: Nil if !config.methods.contains(method) =>
          Left(OAuthError.invalidClient(s"${method.value} is not supported", basic.isDefined))
        case method :: Nil =>
          val credential = method match {
            case ClientAuthMethod.SecretBasic   => secretBasic(basic, formId)
            case ClientAuthMethod.SecretPost    => secretPost(form, formId)
            case ClientAuthMethod.PrivateKeyJwt => clientAssertion(form, formId)
          }
          credential.map(Some(_))
      }
    }
  }

  private def secretBasic(
      basic: Option[BasicCredentials],
      formId: Option[String]
  ): Either[OAuthError, PresentedCredential] =
    for {
      creds <- basic.toRight(failed(ClientAuthMethod.SecretBasic))
      _     <- Either.cond(
        formId.forall(_ == creds.username),
        (),
        OAuthError.invalidRequest("client_id differs from the Authorization header")
      )
      credential <- secret(creds.username, creds.password, ClientAuthMethod.SecretBasic)
    } yield credential

  private def secretPost(form: TokenRequestForm, formId: Option[String]): Either[OAuthError, PresentedCredential] =
    for {
      id         <- formId.toRight(OAuthError.invalidRequest("client_secret needs client_id"))
      value      <- form.required("client_secret")
      credential <- secret(id, value, ClientAuthMethod.SecretPost)
    } yield credential

  /** An id that is not well formed is one no client can have, so it fails like an unknown one. */
  private def secret(id: String, value: String, method: ClientAuthMethod): Either[OAuthError, PresentedCredential] =
    (for {
      clientId <- ClientId.either(id)
      secret   <- ClientSecret.either(value)
    } yield PresentedCredential.Secret(clientId, secret, method)).left.map(_ => failed(method))

  /** `iss` and `sub` MUST both be the client id, and `client_id`, if sent, the same (RFC 7523 section 3, RFC 7521
    * section 4.2).
    */
  private def clientAssertion(
      form: TokenRequestForm,
      formId: Option[String]
  ): Either[OAuthError, PresentedCredential] =
    for {
      kind <- form.required("client_assertion_type")
      _    <- Either.cond(
        kind == ClientAuthMethod.JwtClientAssertionType,
        (),
        OAuthError.invalidRequest(s"unsupported client_assertion_type $kind")
      )
      raw      <- form.required("client_assertion")
      (jwt, c) <- JwtService.parse(raw, config.maxAssertionBytes).left.map(_ => badAssertion)
      iss      <- Option(c.getIssuer).filter(i => Option(c.getSubject).contains(i)).toRight(badAssertion)
      _        <- Either.cond(
        formId.forall(_ == iss),
        (),
        OAuthError.invalidRequest("client_id differs from the client assertion")
      )
      id <- ClientId.either(iss).left.map(_ => badAssertion)
    } yield PresentedCredential.SignedAssertion(id, jwt, c)

  /** @param registered
    *   the client with the id that was presented, if there is one
    */
  def checkSecret(
      presented: PresentedCredential.Secret,
      registered: Option[RegisteredClient]
  ): Either[OAuthError, AuthenticatedClient] =
    registered.map(_.credential) match {
      case Some(RegisteredCredential.Secret(hash, allowPost))
          if (presented.method != ClientAuthMethod.SecretPost || allowPost) && hash.matches(presented.secret) =>
        Right(AuthenticatedClient(presented.id, presented.method))
      case _ => Left(failed(presented.method))
    }

  /** The keys that must verify the assertion, once its header is acceptable (RFC 7523 section 3 for client assertions,
    * with RFC 10070).
    */
  def keysFor(
      presented: PresentedCredential.SignedAssertion,
      registered: Option[RegisteredClient]
  ): Either[OAuthError, KeySource] = {
    val header = presented.jwt.getHeader
    registered.map(_.credential) match {
      case Some(RegisteredCredential.PrivateKeyJwt(source))
          if acceptsType(header) && config.allowedAlgorithms.contains(header.getAlgorithm) =>
        Right(source)
      case _ => Left(badAssertion)
    }
  }

  /** @param result
    *   what verifying the signature gave, or why the client's keys could not be fetched
    */
  def checkSignature(result: Either[String, Option[Boolean]]): Either[OAuthError, Unit] =
    result match {
      case Right(verified) => Either.cond(verified.contains(true), (), badAssertion)
      case Left(e)         => Left(OAuthError.keysUnavailable(s"keys of the client unavailable: $e", config.retryAfter))
    }

  /** The assertion's `jti`, and until when it must be remembered: as long as the assertion would be accepted. */
  def checkClaims(c: JWTClaimsSet, now: Instant): Either[OAuthError, (jti: JwtId, acceptedUntil: Instant)] =
    for {
      _ <- JwtService.audiences(c) match {
        case aud :: Nil if aud == config.issuer                                              => Right(())
        case aud :: Nil if config.acceptTokenEndpointAudience && aud == config.tokenEndpoint => Right(())
        case _                                                                               => Left(badAssertion)
      }
      times <- JwtService.checkTimes(c, now, config.clockSkew).left.map(_ => badAssertion)
      exp = times.expiresAt
      // Without iat, the lifetime is counted from now.
      _ <- Either.cond(
        !exp.isAfter(times.issuedAt.getOrElse(now).plusMillis(config.maxAssertionLifetime.toMillis)),
        (),
        badAssertion
      )
      jti <- JwtId.either(Option(c.getJWTID).getOrElse("")).left.map(_ => badAssertion)
    } yield (jti = jti, acceptedUntil = exp.plusMillis(config.clockSkew.toMillis))

  /** @param firstUse
    *   whether the assertion's `jti` had not been used in [[replayNamespace]] before
    */
  def checkFirstUse(
      presented: PresentedCredential.SignedAssertion,
      firstUse: Boolean
  ): Either[OAuthError, AuthenticatedClient] =
    Either.cond(firstUse, AuthenticatedClient(presented.id, ClientAuthMethod.PrivateKeyJwt), badAssertion)
}

private[identitychaining] object ClientAuthenticationRules {

  /** For an AS that authenticates no client: any credentials sent are an error, never silently ignored. */
  def refuseCredentials(basic: Option[BasicCredentials], form: TokenRequestForm): Either[OAuthError, Unit] =
    Either.cond(
      basic.isEmpty && !form.has("client_secret") && !form.has("client_assertion"),
      (),
      OAuthError.invalidClient("this endpoint does not authenticate clients", basic.isDefined)
    )

  /** Where client assertions are remembered, apart from the grants of a trusted domain with the same name. */
  def replayNamespace(id: ClientId): String = s"client:$id"

  private def failed(method: ClientAuthMethod): OAuthError =
    OAuthError.invalidClient("client authentication failed", method == ClientAuthMethod.SecretBasic)

  private def badAssertion: OAuthError = failed(ClientAuthMethod.PrivateKeyJwt)

  private val explicitType = ExpectedJwtType.Explicit("client-authentication+jwt")

  /** RFC 10070 gives client assertions the type `client-authentication+jwt`; older clients send none or `JWT`. */
  private def acceptsType(header: JWSHeader): Boolean =
    explicitType.accepts(header) || ExpectedJwtType.Untyped.accepts(header)
}
