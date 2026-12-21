package identitychaining.authorizationserver.config

import scala.util.control.NoStackTrace

/** The configuration was read but cannot be used, e.g. two registrations with one client id. Raised while the app
  * starts, so it never serves with a configuration it would get wrong.
  */
final class InvalidConfiguration(message: String) extends RuntimeException(message) with NoStackTrace
