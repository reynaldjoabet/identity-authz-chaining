package identitychaining.core.domain.oauth

import identitychaining.core.domain.*
import identitychaining.core.syntax.*

/** A decoded application/x-www-form-urlencoded token request body: every value of every parameter. */
final case class TokenRequestForm(params: Map[String, List[String]]) {

  /** RFC 6749 section 3.2: request parameters MUST NOT be included more than once, and one without a value counts as
    * omitted.
    */
  def optional(name: String): Either[OAuthError, Option[String]] =
    params.getOrElse(name, Nil) match {
      case Nil      => Right(None)
      case v :: Nil => Right(Some(v).filter(_.nonEmpty))
      case _        => Left(OAuthError.invalidRequest(s"$name appears more than once"))
    }

  def required(name: String): Either[OAuthError, String] =
    optional(name).flatMap(_.toRight(OAuthError.invalidRequest(s"$name is missing")))

  def has(name: String): Boolean = params.get(name).exists(_.exists(_.nonEmpty))

  /** The `scope` parameter, if sent. */
  def scope: Either[OAuthError, Option[Set[Scope]]] =
    optional("scope").flatMap(
      _.traverseEither(Scope.parse).left.map(e => OAuthError.invalidScope(s"malformed scope: $e"))
    )

  /** At most one `resource` (RFC 8707): one target per request is what keeps each token's audience to one. */
  def resource: Either[OAuthError, Option[ResourceUri]] =
    params.getOrElse("resource", Nil).filter(_.nonEmpty) match {
      case Nil      => Right(None)
      case r :: Nil => ResourceUri.either(r).map(Some(_)).left.map(e => OAuthError.invalidTarget(s"resource: $e"))
      case _        => Left(OAuthError.invalidTarget("only one resource per request is supported"))
    }

  /** The parameters, with the values of those that carry credentials replaced, for logs. */
  override def toString: String =
    params.map { case (k, vs) =>
      if (TokenRequestForm.Secret.contains(k)) k -> vs.map(_ => "[redacted]") else k -> vs
    }.toString
}

object TokenRequestForm {
  def of(pairs: (String, String)*): TokenRequestForm = TokenRequestForm(pairs.toList.groupMap(_._1)(_._2))

  private val Secret = Set("assertion", "subject_token", "actor_token", "client_secret", "client_assertion")
}
