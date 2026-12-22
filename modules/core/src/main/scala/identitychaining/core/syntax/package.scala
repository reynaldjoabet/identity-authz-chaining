package identitychaining.core.syntax

/** What the project needs of cats' `traverse`, so that the code without effects does not depend on cats. */
extension [A](values: List[A]) {

  /** `f` of every value, or its first Left. */
  private[identitychaining] def traverseEither[E, B](f: A => Either[E, B]): Either[E, List[B]] =
    values.foldRight[Either[E, List[B]]](Right(Nil)) { (a, rest) =>
      for { b <- f(a); bs <- rest } yield b :: bs
    }
}

extension [A](value: Option[A]) {

  /** `f` of the value, if there is one. */
  private[identitychaining] def traverseEither[E, B](f: A => Either[E, B]): Either[E, Option[B]] =
    value match {
      case Some(a) => f(a).map(Some(_))
      case None    => Right(None)
    }
}
