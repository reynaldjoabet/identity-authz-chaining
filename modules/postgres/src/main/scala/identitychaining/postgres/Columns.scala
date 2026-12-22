package identitychaining.postgres

import com.nimbusds.jose.jwk.JWKSet
import scala.util.Try

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.syntax.*

/** Checks the columns that several tables have. */
private[identitychaining] object Columns {

  /** The `jwks`, `jwks_uri` and `issuer_metadata` columns, of which exactly one is set. */
  def keySource(
      jwks: Option[String],
      jwksUri: Option[String],
      issuerMetadata: Option[String]
  ): Either[String, KeySource] =
    (jwks, jwksUri, issuerMetadata) match {
      case (Some(json), None, None) =>
        for {
          set  <- Try(JWKSet.parse(json)).toEither.left.map(_ => "jwks: Should be a JWK Set")
          keys <- VerificationKeys.dropWeak(set.toPublicJWKSet).left.map(e => s"jwks: $e")
        } yield KeySource.Static(keys)
      case (None, Some(url), None) =>
        checked("jwks_uri", url)(HttpsUrl.either).map(u => remote(RemoteKeyLocation.JwksUrl(u)))
      case (None, None, Some(issuer)) =>
        checked("issuer_metadata", issuer)(IssuerId.either).map(i => remote(RemoteKeyLocation.FromMetadata(i)))
      case _ => Left("Should have exactly one of jwks, jwks_uri and issuer_metadata")
    }

  def checked[A](column: String, value: String)(check: String => Either[String, A]): Either[String, A] =
    check(value).left.map(e => s"$column $value: $e")

  def checkedSet[A](column: String, values: List[String])(check: String => Either[String, A]): Either[String, Set[A]] =
    values.traverseEither(checked(column, _)(check)).map(_.toSet)

  private def remote(location: RemoteKeyLocation): KeySource = KeySource.Remote(location)
}
