package identitychaining.testkit

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.sql.Connection
import java.util.HexFormat
import scala.util.Using

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.testkit.TestValues.clientSecret
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain}

/** Writes registrations with plain JDBC, so that a repository is tested on rows it did not write itself. */
object RegistrationRows {

  def insertClients(clients: List[RegisteredClient])(connection: Connection): Unit =
    clients.foreach { client =>
      val (secret, post, keys) = client.credential match {
        // The hash does not give its value away; every test client has the same secret.
        case RegisteredCredential.Secret(_, allowPost)  => (Some(sha256(clientSecret.value)), allowPost, NoKeys)
        case RegisteredCredential.PrivateKeyJwt(source) => (None, false, keyColumns(source))
      }
      insert(
        connection,
        "registered_client (client_id, secret_sha256, allow_post, jwks, jwks_uri, issuer_metadata) VALUES (?, ?, ?, ?::jsonb, ?, ?)",
        client.id +: secret +: post +: keys
      )
    }

  def insertTargets(domains: List[TargetDomain])(connection: Connection): Unit =
    domains.foreach { domain =>
      val tokenEndpoint = domain.audience match {
        case GrantAudience.Issuer             => None
        case GrantAudience.TokenEndpoint(url) => Some(url)
      }
      insert(
        connection,
        "target_domain (id, issuer, audience_token_endpoint, allowed_clients, scopes, forward_claims) VALUES (?, ?, ?, ?, ?, ?)",
        List(domain.id, domain.issuer, tokenEndpoint, domain.allowedClients, domain.scopes, domain.forwardClaims)
      )
      domain.resources.foreach { r =>
        insert(connection, "target_domain_resource (resource, domain_id) VALUES (?, ?)", List(r, domain.id))
      }
      domain.audiences.foreach { a =>
        insert(connection, "target_domain_audience (audience, domain_id) VALUES (?, ?)", List(a, domain.id))
      }
    }

  def insertTrusted(domains: List[TrustedDomain])(connection: Connection): Unit =
    domains.foreach { domain =>
      val jwtType = domain.expectedType match {
        case ExpectedJwtType.Untyped         => None
        case ExpectedJwtType.Explicit(value) => Some(value)
      }
      insert(
        connection,
        """trusted_domain (id, issuer, jwks, jwks_uri, issuer_metadata, jwt_type, scopes, resources, copy_claims)
          |VALUES (?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?)""".stripMargin,
        List(domain.id, domain.issuer) ++ keyColumns(domain.keys) ++
          List(jwtType, domain.scopes, domain.resources, domain.copyClaims)
      )
    }

  def update(sql: String)(connection: Connection): Unit =
    Using.resource(connection.createStatement()) { statement =>
      val _ = statement.executeUpdate(sql)
    }

  private val NoKeys: List[Any] = List(None, None, None)

  private def keyColumns(source: KeySource): List[Any] = source match {
    case KeySource.Static(keys)                                   => List(Some(keys.toString), None, None)
    case KeySource.Remote(RemoteKeyLocation.JwksUrl(url))         => List(None, Some(url), None)
    case KeySource.Remote(RemoteKeyLocation.FromMetadata(issuer)) => List(None, None, Some(issuer))
  }

  private def sha256(text: String): String =
    HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)))

  private def insert(connection: Connection, into: String, values: List[Any]): Unit =
    Using.resource(connection.prepareStatement(s"INSERT INTO $into")) { statement =>
      def column(value: Any): Any = value match {
        case option: Option[?] => option.fold[Any](null)(column)
        case set: Set[?]       => connection.createArrayOf("text", set.toArray[Any].map(_.asInstanceOf[AnyRef]))
        case other             => other
      }
      values.zipWithIndex.foreach((value, i) => statement.setObject(i + 1, column(value)))
      val _ = statement.executeUpdate()
    }
}
