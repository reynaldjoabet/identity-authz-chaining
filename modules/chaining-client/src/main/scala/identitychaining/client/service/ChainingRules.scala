package identitychaining.client.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.ChainingClientError
import identitychaining.client.domain.ChainingClientError.{InvalidResponse, NotConfigured}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.core.domain.oauth.{AccessTokenType, OAuthError}
import identitychaining.core.json.readJson

/** What the client accepts from ASes, and which AS it goes to. */
private[identitychaining] object ChainingRules {

  /** The first AS of `resource` this client has credentials for. */
  def chooseIssuer(
      config: ChainingClientConfig,
      resource: HttpsUrl,
      issuers: List[IssuerId]
  ): Either[ChainingClientError, IssuerId] =
    issuers.find(config.domainBCredentials.contains).toRight {
      NotConfigured(
        if (issuers.isEmpty) s"$resource names no authorization server"
        else s"no credentials for any authorization server of $resource: ${issuers.mkString(", ")}"
      )
    }

  def noCredentials(issuer: IssuerId): ChainingClientError = NotConfigured(s"no credentials for $issuer")

  def resourceUri(url: String): Either[ChainingClientError, ResourceUri] =
    ResourceUri.either(url).left.map(e => InvalidResponse(s"$url as a resource: $e"))

  /** This client sends tokens only as `Authorization: Bearer`; a DPoP or PoP token would need a proof it cannot make.
    */
  def requireBearer(response: AccessTokenResponse): Either[ChainingClientError, AccessTokenResponse] =
    Either.cond(
      response.tokenType.sameAs(AccessTokenType.Bearer),
      response,
      InvalidResponse(s"token_type is ${response.tokenType}: this client uses only Bearer tokens (RFC 6750)")
    )

  /** The token endpoint's answer: successful (RFC 6749 section 5.1) or not (section 5.2). */
  def readTokenResponse[A: JsonValueCodec](status: Int, body: Array[Byte]): Either[ChainingClientError, A] =
    if (status == 200)
      readJson[A](body).left.map(e => InvalidResponse(s"token response: $e"))
    else
      readJson[OAuthError](body) match {
        case Right(e) => Left(ChainingClientError.OAuth(e.copy(status = status)))
        case Left(_)  => Left(InvalidResponse(s"token endpoint returned $status"))
      }
}
