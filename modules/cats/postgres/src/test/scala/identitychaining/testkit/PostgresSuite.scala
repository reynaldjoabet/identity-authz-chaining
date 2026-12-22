package identitychaining.testkit

import munit.Suite

/** Starts PostgreSQL before the first test, so that the start does not count towards that test's timeout. */
trait PostgresSuite extends Suite {
  override def beforeAll(): Unit = TestDatabase.start()
}
