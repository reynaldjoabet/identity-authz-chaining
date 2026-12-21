package identitychaining.core.domain.tokenexchange

import cats.data.Ior
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{GrantType, OAuthError, TokenRequestForm}

/** The token exchange request (RFC 8693 section 2.1; RFC 10092 section 2.3.1), with the parameters identity chaining
  * uses. The client writes it with [[toForm]] and A's token endpoint reads it with [[TokenExchangeRequest.from]].
  *
  * @param target
  *   domain B, named by `resource`, `audience` or both. RFC 10092 section 2.3.1 requires one of them, so a request
  *   without a target cannot be built.
  */
private[identitychaining] final case class TokenExchangeRequest(
    subjectToken: SubjectToken,
    subjectTokenType: TokenTypeId,
    target: Ior[ResourceUri, Audience],
    scope: Option[Set[Scope]]
) {

  /** The form parameters, `grant_type` included, asking for a JWT. Client authentication is added by the client. */
  def toForm: List[(String, String)] =
    List(
      "grant_type"           -> GrantType.TokenExchange.value,
      "subject_token"        -> subjectToken.value,
      "subject_token_type"   -> (subjectTokenType: String),
      "requested_token_type" -> TokenTypeId.Jwt
    ) ++ target.left.map(r => "resource" -> (r: String)) ++ target.right.map(a => "audience" -> (a: String)) ++
      scope.map(s => "scope" -> Scope.render(s))
}

private[identitychaining] object TokenExchangeRequest {

  /** The request's parameters. `grant_type` is checked before. */
  def from(form: TokenRequestForm): Either[OAuthError, TokenExchangeRequest] =
    for {
      rawToken  <- form.required("subject_token")
      token     <- SubjectToken.either(rawToken).leftMap(e => OAuthError.invalidRequest(s"subject_token: $e"))
      rawType   <- form.required("subject_token_type")
      tokenType <- TokenTypeId.either(rawType).leftMap(e => OAuthError.invalidRequest(s"subject_token_type: $e"))
      requested <- form.optional("requested_token_type")
      _         <- Either.cond(
        requested.forall(_ == TokenTypeId.Jwt),
        (),
        OAuthError.invalidRequest(s"requested_token_type must be ${TokenTypeId.Jwt}")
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
      target <- Ior
        .fromOptions(resource, audience)
        .toRight(OAuthError.invalidTarget("resource or audience is required"))
      scope <- form.scope
    } yield TokenExchangeRequest(token, tokenType, target, scope)
}
