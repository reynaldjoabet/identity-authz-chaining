package identitychaining.client.service

import identitychaining.client.domain.ChainingClientError.InvalidResponse
import identitychaining.client.domain.{ChainingClientError, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.{IssuerMetadata, ProtectedResourceMetadata}
import identitychaining.core.service.WellKnownService
import identitychaining.core.syntax.*

/** Where metadata documents are, and what they must say. */
private[identitychaining] object DiscoveryRules {

  def resourceMetadataUrl(resource: HttpsUrl): Either[ChainingClientError, HttpsUrl] =
    WellKnownService.protectedResource(resource).left.map(InvalidResponse(_))

  /** The ASes in a resource's metadata. Its `resource` MUST be the identifier asked for (RFC 9728 section 3.3). */
  def authorizationServers(resource: HttpsUrl, body: Array[Byte]): Either[ChainingClientError, List[IssuerId]] =
    for {
      md      <- ProtectedResourceMetadata.parse(body).left.map(e => InvalidResponse(s"resource metadata: $e"))
      _       <- Either.cond(md.resource == resource, (), InvalidResponse(s"metadata is for ${md.resource}"))
      servers <- md.authorizationServers
        .getOrElse(Nil)
        .traverseEither(s => IssuerId.either(s).left.map(e => InvalidResponse(s"authorization server $s: $e")))
    } yield servers

  /** The AS its metadata describes. Its `issuer` MUST be the one asked for (RFC 8414 section 3.3). */
  def authorizationServer(issuer: IssuerId, body: Array[Byte]): Either[ChainingClientError, RemoteAuthorizationServer] =
    for {
      md  <- IssuerMetadata.parse(body).left.map(e => InvalidResponse(s"issuer metadata: $e"))
      _   <- Either.cond(md.issuer == issuer, (), InvalidResponse(s"metadata issuer ${md.issuer} is not $issuer"))
      raw <- md.tokenEndpoint.toRight(InvalidResponse("metadata has no token_endpoint"))
      te  <- HttpsUrl.either(raw).left.map(e => InvalidResponse(s"token_endpoint $raw: $e"))
    } yield RemoteAuthorizationServer(issuer, te)
}
