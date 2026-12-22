package identitychaining.core.http

import java.net.URI
import scala.util.Try

import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.GrantType
import identitychaining.core.syntax.*

/** Where an AS serves its documents and its token endpoint: the paths of the URLs its metadata advertises, and for the
  * metadata itself `/.well-known/oauth-authorization-server` followed by the issuer's path (RFC 8414 section 3).
  */
private[identitychaining] final case class EndpointPaths(token: String, metadata: String, jwks: Option[String])

private[identitychaining] object EndpointPaths {

  /** Refuses routes that could not work: no grant or one grant twice, or a JWK Set without a `jwks_uri` or the other
    * way round.
    *
    * @param grantTypes
    *   those the token endpoint has a handler for
    */
  def from(
      metadata: AuthorizationServerMetadata,
      grantTypes: List[GrantType],
      servesJwks: Boolean
  ): Either[String, EndpointPaths] =
    for {
      _          <- Either.cond(grantTypes.nonEmpty, (), "no grant handler")
      _          <- Either.cond(grantTypes.distinct.sizeIs == grantTypes.size, (), "two handlers for one grant_type")
      tokenPath  <- pathOf(metadata.tokenEndpoint)
      jwksPath   <- metadata.jwksUri.traverseEither(pathOf)
      _          <- Either.cond(servesJwks == jwksPath.isDefined, (), "jwks and the metadata's jwks_uri go together")
      issuerPath <- pathOf(metadata.issuer).map(p => if (p == "/") "" else p)
    } yield EndpointPaths(tokenPath, s"/.well-known/oauth-authorization-server$issuerPath", jwksPath)

  private def pathOf(url: String): Either[String, String] =
    Try(URI(url)).toEither.left
      .map(e => s"$url: ${e.getMessage}")
      .map(u => Option(u.getRawPath).filter(_.nonEmpty).getOrElse("/"))
}
