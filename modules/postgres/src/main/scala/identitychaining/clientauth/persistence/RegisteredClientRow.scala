package identitychaining.clientauth.persistence

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.postgres.{Columns, UnreadableRow}

/** A row of `registered_client`, for the repositories of every database library. Their codecs check each column. */
private[identitychaining] final case class RegisteredClientRow(
    clientId: ClientId,
    secretSha256: Option[ClientSecretHash],
    allowPost: Boolean,
    jwks: Option[VerificationKeys],
    jwksUri: Option[HttpsUrl],
    issuerMetadata: Option[IssuerId]
) {
  def toDomain: Either[UnreadableRow, RegisteredClient] =
    secretSha256
      .map(RegisteredCredential.Secret(_, allowPost))
      .fold(Columns.keySource(jwks, jwksUri, issuerMetadata).map(RegisteredCredential.PrivateKeyJwt(_)))(Right(_))
      .map(RegisteredClient(clientId, _))
      .left
      .map(e => UnreadableRow(s"registered_client $clientId: $e"))
}
