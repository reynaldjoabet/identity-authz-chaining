package identitychaining.authorizationserver.config

import identitychaining.core.http.OutgoingAddresses

/** The `ALLOW_PRIVATE_NETWORKS` setting: whether keys may be fetched from an address in a private network. */
object OutgoingAddressesSetting {
  def parse(s: String): Either[String, OutgoingAddresses] = s match {
    case "true"  => Right(OutgoingAddresses.PrivateNetworksAllowed)
    case "false" => Right(OutgoingAddresses.PublicOnly)
    case _       => Left("Should be true or false")
  }
}
