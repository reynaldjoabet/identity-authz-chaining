package identitychaining.tokenexchange.service

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{OAuthError, OAuthErrorCode, TokenRequestForm}
import identitychaining.core.domain.tokenexchange.{ExchangeTarget, TokenExchangeRequest, TokenExchangeResponse}
import identitychaining.core.syntax.*
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.{
  JwtAuthorizationGrant,
  SubjectTokenError,
  TargetDomain,
  TranscribedClaims,
  ValidatedSubjectToken
}

/** What a token exchange may do, step by step. The `TokenExchangeService` of each effect library calls the steps in the
  * order they are written here, and does the lookups in between.
  */
private[identitychaining] final class TokenExchangeRules(config: TokenExchangeConfig) {

  /** Target errors point to the page that lists this AS's target domains, if the config names one. */
  def readRequest(form: TokenRequestForm): Either[OAuthError, TokenExchangeRequest] =
    TokenExchangeRequest.from(form).left.map { e =>
      if (e.error == OAuthErrorCode.InvalidTarget) e.copy(uri = config.errorUri) else e
    }

  /** The domain a request names. RFC 8693 lets a request name its target with `resource`, `audience` or both; if both
    * are sent they must name the same domain.
    *
    * @param byResource
    *   the domain the request's `resource` names, if it has one and a domain has that name
    * @param byAudience
    *   the same for its `audience`
    */
  def targetDomain(
      target: ExchangeTarget,
      byResource: Option[TargetDomain],
      byAudience: Option[TargetDomain]
  ): Either[OAuthError, TargetDomain] = {
    def fromResource(r: ResourceUri) = byResource.toRight(refused(s"resource $r is not a known domain"))
    def fromAudience(a: Audience)    = byAudience.toRight(refused(s"audience $a is not a known domain"))
    target match {
      case ExchangeTarget.ByResource(r) => fromResource(r)
      case ExchangeTarget.ByAudience(a) => fromAudience(a)
      case ExchangeTarget.ByBoth(r, a)  =>
        for {
          domain <- fromResource(r)
          other  <- fromAudience(a)
          _      <- Either.cond(domain.id == other.id, (), refused("resource and audience name different domains"))
        } yield domain
    }
  }

  /** The requesting client: the authenticated one, or for a public client the `client_id` it names, which it is not
    * proven to own.
    */
  def clientId(client: Option[AuthenticatedClient], form: TokenRequestForm): Either[OAuthError, Option[ClientId]] =
    client match {
      case Some(c) => Right(Some(c.id))
      case None    =>
        form.optional("client_id").flatMap {
          _.traverseEither(ClientId.either).left.map(e => OAuthError.invalidRequest(s"client_id: $e"))
        }
    }

  def checkMayChain(target: TargetDomain, client: Option[ClientId]): Either[OAuthError, Unit] =
    Either.cond(
      target.allowedClients.forall(allowed => client.exists(allowed.contains)),
      (),
      refused(s"this client may not chain to ${target.id}")
    )

  def subjectTokenRefused(e: SubjectTokenError): OAuthError =
    e match {
      case SubjectTokenError.UnsupportedType(t) => OAuthError.invalidRequest(s"unsupported subject_token_type $t")
      case SubjectTokenError.Invalid(reason)    => OAuthError.invalidRequest(s"subject_token: $reason")
      case SubjectTokenError.NotForThisClient   =>
        OAuthError.invalidRequest("subject_token was not issued to this client")
      case SubjectTokenError.KeysUnavailable(reason) =>
        OAuthError.keysUnavailable(s"keys for the subject_token unavailable: $reason", config.retryAfter)
    }

  /** The scope of the grant: what was asked for, within what the `subject_token` and the target allow (RFC 10092
    * section 2.5, "controlling scope"). Nothing asked for means all that is allowed. If neither the token nor the
    * target lists scopes, nobody granted any, so a request for one is refused. An empty result is refused rather than
    * sent without a scope, which B's AS could read as "no limit".
    */
  def limitScope(
      subject: ValidatedSubjectToken,
      target: TargetDomain,
      requested: Option[Set[Scope]]
  ): Either[OAuthError, Option[Set[Scope]]] = {
    val ceiling = (subject.scope, target.scopes) match {
      case (Some(t), Some(p)) => Some(t.intersect(p))
      case (t, p)             => t.orElse(p)
    }
    val granted = requested.fold(ceiling)(r => Some(r.intersect(ceiling.getOrElse(Set.empty))))
    granted match {
      case Some(s) if s.isEmpty => Left(OAuthError.invalidScope("none of the requested scope may be chained"))
      case other                => Right(other)
    }
  }

  def transcriptionRefused(reason: String): OAuthError = refused(reason)

  /** Claims transcription may narrow the scope it is given, not widen it. */
  def checkTranscribed(content: TranscribedClaims, scope: Option[Set[Scope]]): Either[OAuthError, Unit] =
    Either.cond(
      content.scope.forall(s => scope.exists(s.subsetOf)) && (content.scope.isDefined || scope.isEmpty),
      (),
      OAuthError.invalidScope("claims transcription widened the scope")
    )

  /** The scope is reported only if it differs from the one asked for. */
  def response(
      grant: JwtAuthorizationGrant,
      content: TranscribedClaims,
      request: TokenExchangeRequest
  ): TokenExchangeResponse =
    TokenExchangeResponse(
      grant.assertion,
      Some(grant.expiresInSeconds),
      content.scope.filterNot(s => request.scope.contains(s))
    )

  private def refused(reason: String): OAuthError = OAuthError.invalidTarget(reason).copy(uri = config.errorUri)
}

private[identitychaining] object TokenExchangeRules {

  /** The user's `sub` as domain A knows it, and only the target's `forwardClaims`. */
  def forwardConfigured(
      subject: ValidatedSubjectToken,
      target: TargetDomain,
      scope: Option[Set[Scope]]
  ): TranscribedClaims =
    TranscribedClaims(
      subject.subject,
      scope,
      subject.claims.filter { case (k, _) => target.forwardClaims.contains(k) }
    )
}
