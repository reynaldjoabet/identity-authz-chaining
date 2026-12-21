package identitychaining.core.domain

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import io.github.iltotore.iron.*
import io.github.iltotore.iron.constraint.all.*

import identitychaining.core.json.stringCodec

/** One OAuth scope, such as `tickets:read`. RFC 6749 section 3.3 calls it a `scope-token`:
  * `1*( %x21 / %x23-5B / %x5D-7E )`. The `scope` parameter and claim hold a set of them, separated by spaces.
  */
type Scope = Scope.T
object Scope extends RefinedSubtype[String, Match["[\\x21\\x23-\\x5B\\x5D-\\x7E]+"]] {
  given CanEqual[T, T] = CanEqual.derived

  /** A space-separated scope string. It must name at least one scope (RFC 6749 section 3.3), so that an empty string is
    * never mistaken for "no scope was specified".
    */
  def parse(scope: String): Either[String, Set[Scope]] =
    scope.split(' ').iterator.filter(_.nonEmpty).toList match {
      case Nil    => Left("Should name at least one scope")
      case tokens =>
        tokens
          .foldRight[Either[String, List[Scope]]](Right(Nil)) { (t, acc) =>
            for { s <- either(t); ss <- acc } yield s :: ss
          }
          .map(_.toSet)
    }

  def render(scopes: Set[Scope]): String =
    scopes.toList.sorted[String].mkString(" ")

  /** `scope` in a token response: one space-separated string, read with [[parse]]. */
  private[core] given setCodec: JsonValueCodec[Set[Scope]] = stringCodec("scope")(parse)(render)
}
