package identitychaining.authorizationserver.config

import identitychaining.core.syntax.*

/** Checks every value of a list in the registrations file. The error names the field and the value.
  */
private[config] def parseAll[A](field: String, values: List[String])(
    f: String => Either[String, A]
): Either[String, Set[A]] =
  values.traverseEither(v => f(v).left.map(e => s"$field $v: $e")).map(_.toSet)
