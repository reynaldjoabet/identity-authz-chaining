package identitychaining.model

import java.net.URI
import scala.util.Try

private[identitychaining] object UriChecks {
  def https(value: String, allowQuery: Boolean): Boolean =
    Try(new URI(value)).toOption.exists { u =>
      "https".equals(u.getScheme) &&
      u.getHost != null && u.getHost.nonEmpty &&
      u.getRawFragment == null &&
      (allowQuery || u.getRawQuery == null)
    }

  def absoluteWithoutFragment(value: String): Boolean =
    Try(new URI(value)).toOption.exists(u => u.isAbsolute && u.getRawFragment == null)
}
