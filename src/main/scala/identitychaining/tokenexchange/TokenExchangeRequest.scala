package identitychaining.tokenexchange

import cats.syntax.all.*

import identitychaining.IdentityChaining
import identitychaining.model.*
import identitychaining.oauth.*

/** The parameters of a token exchange request (RFC 8693 section 2.1) that identity chaining uses. */
private final case class TokenExchangeRequest(
    subjectToken: SubjectToken,
    subjectTokenType: TokenTypeId,
    resource: Option[ResourceUri],
    audience: Option[Audience],
    scope: Option[Set[Scope]]
)

private object TokenExchangeRequest {
  def from(form: TokenRequestForm): Either[OAuthError, TokenExchangeRequest] =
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
    } yield TokenExchangeRequest(token, tokenType, resource, audience, scope)
}
