package identitychaining.tokenexchange.service

import cats.data.{EitherT, Ior}
import cats.effect.Sync
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.clientauth.service.ClientAuthenticationService
import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, OAuthErrorCode, TokenRequestForm}
import identitychaining.core.domain.tokenexchange.{TokenExchangeRequest, TokenExchangeResponse}
import identitychaining.core.service.ports.GrantTypeService
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.{SubjectTokenError, TargetDomain}
import identitychaining.tokenexchange.service.ports.TargetDomainRepository

/** The token endpoint of the AS of domain A for identity chaining (RFC 10092 section 2.3): a token exchange (RFC 8693)
  * whose result is a JWT grant for the AS of domain B.
  *
  * In order, it checks:
  *   1. the client (section 5.1), required unless the config allows public clients;
  *   1. the request: `subject_token` and its type, `requested_token_type` (only a JWT can be issued), no `actor_token`;
  *   1. the target: `resource` or `audience` names one target domain this client may chain to;
  *   1. the `subject_token`, and that this client may use it (section 5.3);
  *   1. the scope: no wider than the `subject_token`'s or the target's (section 2.5);
  *   1. claims transcription, then signs the grant.
  */
final class TokenExchangeService[F[_]: Sync](
    config: TokenExchangeConfig,
    clients: ClientAuthenticationService[F],
    targets: TargetDomainRepository[F],
    subjectTokens: SubjectTokenValidationService[F],
    transcription: ClaimsTranscriptionService[F],
    grants: JwtAuthorizationGrantIssuanceService[F]
) extends GrantTypeService[F] {

  type Response = TokenExchangeResponse

  private type Result[A] = EitherT[F, OAuthError, A]

  val grantType: GrantType = GrantType.TokenExchange

  val responseCodec: JsonValueCodec[TokenExchangeResponse] = TokenExchangeResponse.codec

  def handle(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, TokenExchangeResponse]] = {
    val flow: Result[TokenExchangeResponse] = for {
      _      <- EitherT.fromEither[F](checkGrantType(form))
      client <- EitherT(clients.authenticate(basic, form))
      _      <- EitherT.cond[F](
        client.isDefined || !config.requireClientAuthentication,
        (),
        OAuthError.invalidClient("client authentication is required", basic.isDefined)
      )
      request <- EitherT.fromEither[F](TokenExchangeRequest.from(form).leftMap(withErrorUri))
      target  <- EitherT(resolveTarget(request.target))
        .leftMap(e => OAuthError.invalidTarget(e).copy(uri = config.errorUri))
      // A public client is named by its client_id, which it is not proven to own.
      clientId <- EitherT.fromEither[F](clientIdOf(client, form))
      _        <- EitherT.cond[F](
        target.allowedClients.forall(allowed => clientId.exists(allowed.contains)),
        (),
        OAuthError.invalidTarget(s"this client may not chain to ${target.id}").copy(uri = config.errorUri)
      )
      subject <- EitherT(subjectTokens.validate(request.subjectToken, request.subjectTokenType, clientId))
        .leftMap(subjectError)
      scope   <- EitherT.fromEither[F](limitScope(subject.scope, target.scopes, request.scope))
      content <- EitherT(transcription.transcribe(subject, client, target, scope))
        .leftMap(e => OAuthError.invalidTarget(e).copy(uri = config.errorUri))
      _ <- EitherT.cond[F](
        content.scope.forall(s => scope.exists(s.subsetOf)) && (content.scope.isDefined || scope.isEmpty),
        (),
        OAuthError.invalidScope("claims transcription widened the scope")
      )
      grant <- EitherT.liftF(grants.issue(content, target, client.map(_.id).orElse(clientId), subject.expiresAt))
    } yield TokenExchangeResponse(
      grant.assertion,
      Some(grant.expiresInSeconds),
      content.scope.filterNot(s => request.scope.contains(s))
    )
    flow.value
  }

  private def checkGrantType(form: TokenRequestForm): Either[OAuthError, Unit] =
    form.required("grant_type").flatMap { g =>
      Either.cond(g == grantType.value, (), OAuthError.unsupportedGrantType(s"unsupported grant_type $g"))
    }

  /** The domain a request names. RFC 8693 lets a request name its target with `resource`, `audience` or both; if both
    * are sent they must name the same domain.
    */
  private def resolveTarget(target: Ior[ResourceUri, Audience]): F[Either[String, TargetDomain]] = {
    def byResource(r: ResourceUri) = targets.forResource(r).map(_.toRight(s"resource $r is not a known domain"))
    def byAudience(a: Audience)    = targets.forAudience(a).map(_.toRight(s"audience $a is not a known domain"))
    target match {
      case Ior.Left(r)    => byResource(r)
      case Ior.Right(a)   => byAudience(a)
      case Ior.Both(r, a) =>
        (byResource(r), byAudience(a)).mapN { (fromResource, fromAudience) =>
          (fromResource, fromAudience).tupled.flatMap { case (d, other) =>
            Either.cond(d.id == other.id, d, "resource and audience name different domains")
          }
        }
    }
  }

  /** Target errors point to the page that lists this AS's target domains, if the config names one. */
  private def withErrorUri(e: OAuthError): OAuthError =
    if (e.error == OAuthErrorCode.InvalidTarget) e.copy(uri = config.errorUri) else e

  private def clientIdOf(
      client: Option[AuthenticatedClient],
      form: TokenRequestForm
  ): Either[OAuthError, Option[ClientId]] =
    client match {
      case Some(c) => Right(Some(c.id))
      case None    =>
        form
          .optional("client_id")
          .flatMap(_.traverse(id => ClientId.either(id).leftMap(e => OAuthError.invalidRequest(s"client_id: $e"))))
    }

  /** The scope of the grant: what was asked for, within what the `subject_token` and the target allow (RFC 10092
    * section 2.5, "controlling scope"). Nothing asked for means all that is allowed. An empty result is refused rather
    * than sent without a scope, which B's AS could read as "no limit".
    */
  private def limitScope(
      ofToken: Option[Set[Scope]],
      ofTarget: Option[Set[Scope]],
      requested: Option[Set[Scope]]
  ): Either[OAuthError, Option[Set[Scope]]] = {
    val ceiling = (ofToken, ofTarget) match {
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
