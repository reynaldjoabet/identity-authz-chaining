package identitychaining.exchange

import cats.data.EitherT
import cats.effect.Sync
import cats.syntax.all.*

import identitychaining.IdentityChaining
import identitychaining.model.*
import identitychaining.oauth.*

/** The token endpoint of the AS of domain A for identity chaining (RFC 10092 section 2.3): a token exchange (RFC 8693)
  * whose result is a JWT grant for the AS of domain B.
  *
  * In order, it checks:
  *   1. the client (section 5.1), required unless the config allows public clients;
  *   1. the request: `subject_token` and its type, `requested_token_type` (only a JWT can be issued), no `actor_token`;
  *   1. the target: `resource` or `audience` names one partner domain this client may chain to;
  *   1. the `subject_token`, and that this client may use it (section 5.3);
  *   1. the scope: no wider than the `subject_token`'s or the partner's (section 2.5);
  *   1. claims transcription, then signs the grant.
  */
final class TokenExchangeEndpoint[F[_]: Sync](
    config: TokenExchangeConfig,
    clients: ClientAuthenticator[F],
    partners: PartnerDomains,
    subjectTokens: SubjectTokenValidator[F],
    transcription: GrantTranscription[F],
    grants: JwtGrantIssuer[F]
) extends GrantHandler[F] {

  private type Result[A] = EitherT[F, OAuthError, A]

  val grantType: String = IdentityChaining.TokenExchangeGrantType

  def handle(basic: Option[BasicCredentials], form: Form): F[Either[OAuthError, TokenResponse]] = {
    val flow: Result[TokenResponse] = for {
      _      <- EitherT.fromEither[F](checkGrantType(form))
      client <- EitherT(clients.authenticate(basic, form))
      _      <- EitherT.cond[F](
        client.isDefined || !config.requireClientAuthentication,
        (),
        OAuthError.invalidClient("client authentication is required", basic.isDefined)
      )
      request <- EitherT.fromEither[F](ExchangeRequest.from(form))
      partner <- EitherT.fromEither[F](
        partners
          .resolve(request.resource, request.audience)
          .leftMap(e => OAuthError.invalidTarget(e).copy(uri = config.errorUri))
      )
      // A public client is named by its client_id, which it is not proven to own.
      clientId <- EitherT.fromEither[F](requesterOf(client, form))
      _        <- EitherT.cond[F](
        partner.allowedClients.forall(allowed => clientId.exists(allowed.contains)),
        (),
        OAuthError.invalidTarget(s"this client may not chain to ${partner.id}").copy(uri = config.errorUri)
      )
      subject <- EitherT(subjectTokens.validate(request.subjectToken, request.subjectTokenType, clientId))
        .leftMap(subjectError)
      scope   <- EitherT.fromEither[F](narrow(subject.scope, partner.scopes, request.scope))
      content <- EitherT(transcription.transcribe(subject, client, partner, scope))
        .leftMap(e => OAuthError.invalidTarget(e).copy(uri = config.errorUri))
      _ <- EitherT.cond[F](
        content.scope.forall(s => scope.exists(s.subsetOf)) && (content.scope.isDefined || scope.isEmpty),
        (),
        OAuthError.invalidScope("claims transcription widened the scope")
      )
      grant <- EitherT.liftF(grants.issue(content, partner, client.map(_.id).orElse(clientId), subject.expiresAt))
    } yield TokenResponse(
      grant.token,
      IdentityChaining.NotApplicableTokenType,
      grant.expiresInSeconds,
      content.scope.filterNot(s => request.scope.contains(s)),
      Some(TokenTypeId.Jwt)
    )
    flow.value
  }

  private def checkGrantType(form: Form): Either[OAuthError, Unit] =
    form.required("grant_type").flatMap { g =>
      Either.cond(g == grantType, (), OAuthError.unsupportedGrantType(s"unsupported grant_type $g"))
    }

  private def requesterOf(client: Option[AuthenticatedClient], form: Form): Either[OAuthError, Option[ClientId]] =
    client match {
      case Some(c) => Right(Some(c.id))
      case None    =>
        form
          .optional("client_id")
          .flatMap(_.traverse(id => ClientId.either(id).leftMap(e => OAuthError.invalidRequest(s"client_id: $e"))))
    }

  /** The scope of the grant: what was asked for, within what the `subject_token` and the partner allow (RFC 10092
    * section 2.5, "controlling scope"). Nothing asked for means all that is allowed. An empty result is refused rather
    * than sent without a scope, which B's AS could read as "no limit".
    */
  private def narrow(
      ofToken: Option[Set[Scope]],
      ofPartner: Option[Set[Scope]],
      requested: Option[Set[Scope]]
  ): Either[OAuthError, Option[Set[Scope]]] = {
    val ceiling = (ofToken, ofPartner) match {
      case (Some(t), Some(p)) => Some(t.intersect(p))
      case (t, p)             => t.orElse(p)
    }
    val granted = (requested, ceiling) match {
      case (Some(r), Some(c)) => Some(r.intersect(c))
      case (r, c)             => r.orElse(c)
    }
    granted match {
      case Some(s) if s.isEmpty => Left(OAuthError.invalidScope("none of the requested scope may be chained"))
      case other                => Right(other)
    }
  }

  private def subjectError(e: SubjectTokenError): OAuthError =
    e match {
      case SubjectTokenError.UnsupportedType(t) => OAuthError.invalidRequest(s"unsupported subject_token_type $t")
      case SubjectTokenError.Invalid(reason)    => OAuthError.invalidRequest(s"subject_token: $reason")
      case SubjectTokenError.NotForThisClient   =>
        OAuthError.invalidRequest("subject_token was not issued to this client")
      case SubjectTokenError.KeysUnavailable(reason) =>
        OAuthError.keysUnavailable(s"keys for the subject_token unavailable: $reason", config.retryAfter)
    }
}

/** The parameters of a token exchange request (RFC 8693 section 2.1) that identity chaining uses. */
private final case class ExchangeRequest(
    subjectToken: SubjectToken,
    subjectTokenType: TokenTypeId,
    resource: Option[ResourceUri],
    audience: Option[Audience],
    scope: Option[Set[Scope]]
)

private object ExchangeRequest {
  def from(form: Form): Either[OAuthError, ExchangeRequest] =
    for {
      rawToken  <- form.required("subject_token")
      token     <- SubjectToken.either(rawToken).leftMap(e => OAuthError.invalidRequest(s"subject_token: $e"))
      rawType   <- form.required("subject_token_type")
      tokenType <- TokenTypeId.either(rawType).leftMap(e => OAuthError.invalidRequest(s"subject_token_type: $e"))
      requested <- form.optional("requested_token_type")
      _         <- Either.cond(
        requested.forall(_ == IdentityChaining.JwtTokenType),
        (),
        OAuthError.invalidRequest(s"requested_token_type must be ${IdentityChaining.JwtTokenType}")
      )
      // Delegation (RFC 8693 section 1.1) is not part of RFC 10092; accepting an actor_token and ignoring it would hide
      // that from the client.
      _ <- Either.cond(
        !form.has("actor_token") && !form.has("actor_token_type"),
        (),
        OAuthError.invalidRequest("actor_token is not supported")
      )
      resource <- form.resource
      audience <- form.params.getOrElse("audience", Nil).filter(_.nonEmpty) match {
        case Nil      => Right(None)
        case a :: Nil => Audience.either(a).bimap(e => OAuthError.invalidTarget(s"audience: $e"), Some(_))
        case _        => Left(OAuthError.invalidTarget("only one audience per request is supported"))
      }
      scope <- form.scope
    } yield ExchangeRequest(token, tokenType, resource, audience, scope)
}
