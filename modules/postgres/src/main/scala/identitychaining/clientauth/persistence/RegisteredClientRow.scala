package identitychaining.clientauth.persistence

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.postgres.{Columns, UnreadableRow}

/** A row of `registered_client`, for the repositories of every database library. The fields are plain strings because
  * nothing has checked them yet: [[toDomain]] does.
  */
private[identitychaining] final case class RegisteredClientRow(
    clientId: String,
    secretSha256: Option[String],
    allowPost: Boolean,
    jwks: Option[String],
    jwksUri: Option[String],
    issuerMetadata: Option[String]
) {

  def toDomain: Either[UnreadableRow, RegisteredClient] = {
    val credential = secretSha256 match {
      case Some(hex) => ClientSecretHash.fromHex(hex).map(RegisteredCredential.Secret(_, allowPost))
      case None      => Columns.keySource(jwks, jwksUri, issuerMetadata).map(RegisteredCredential.PrivateKeyJwt(_))
    }
    (for {
      id <- Columns.checked("client_id", clientId)(ClientId.either)
      c  <- credential
    } yield RegisteredClient(id, c)).left.map(e => UnreadableRow(s"registered_client $clientId: $e"))
  }
}
