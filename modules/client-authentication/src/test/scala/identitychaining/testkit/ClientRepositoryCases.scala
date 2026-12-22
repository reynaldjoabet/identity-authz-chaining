package identitychaining.testkit

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.testkit.TestValues.*

/** What every `ClientRepository` must do, whatever it stores the clients in. The cats and the ZIO tests both run these.
  */
object ClientRepositoryCases {

  private val withSecret = RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash))
  private val withPost   =
    RegisteredClient(ClientId("client-post"), RegisteredCredential.Secret(clientSecret.hash, allowPost = true))
  private val withKeys =
    RegisteredClient(ClientId("client-keys"), RegisteredCredential.PrivateKeyJwt(KeySource.Static(jwks(aKey))))
  private val withJwksUrl = RegisteredClient(
    ClientId("client-jwks-url"),
    RegisteredCredential.PrivateKeyJwt(KeySource.Remote(RemoteKeyLocation.JwksUrl(aJwksUri)))
  )

  val registered: List[RegisteredClient] = List(withSecret, withPost, withKeys, withJwksUrl)

  /** What is looked up in a repository of the `registered` clients, and what it must find. */
  val lookups: List[(String, ClientId, Option[RegisteredClient])] =
    registered.map(client => (s"finds ${client.id} as it was registered", client.id, Some(client))) ++ List(
      ("finds nothing for an id nobody has", ClientId("nobody"), None),
      ("tells ids apart by case", ClientId("CLIENT-A"), None),
      ("tells ids apart by a space at the end", ClientId("client-a "), None),
      ("does not take an id for a pattern", ClientId("client%"), None)
    )

  /** Clients that cannot all be registered. */
  val refused: List[(String, List[RegisteredClient])] =
    List("an id registered twice" -> List(withSecret, withPost.copy(id = withSecret.id)))

  /** Compares secrets by what they accept: a [[identitychaining.core.domain.ClientSecretHash]] read from a store is
    * another object.
    */
  def same(found: Option[RegisteredClient], expected: Option[RegisteredClient]): Boolean =
    (found, expected) match {
      case (
            Some(RegisteredClient(a, RegisteredCredential.Secret(hash, post))),
            Some(RegisteredClient(b, RegisteredCredential.Secret(_, expectedPost)))
          ) =>
        a == b && hash.matches(clientSecret) && post == expectedPost
      case _ => found.equals(expected)
    }
}
