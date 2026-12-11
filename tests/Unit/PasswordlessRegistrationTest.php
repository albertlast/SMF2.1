<?php

/**
 * Simple Machines Forum (SMF)
 *
 * @package SMF
 * @author Simple Machines https://www.simplemachines.org
 * @copyright 2026 Simple Machines and individual contributors
 * @license https://www.simplemachines.org/about/smf/license.php BSD
 *
 * @version 3.0 Alpha 5-dev
 */

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunTestsInSeparateProcesses;
use PHPUnit\Framework\TestCase;
use SMF\Authentication\Credential;
use SMF\Db\DatabaseApi as Db;
use SMF\Db\DatabaseApiInterface;

#[CoversClass(Credential::class)]
#[RunTestsInSeparateProcesses]
#[PreserveGlobalState(false)]
final class PasswordlessRegistrationTest extends TestCase
{
	public function testMemberAndCredentialCommitTogether(): void
	{
		$this->assertSame(42, $this->persistWithOwner(42, ['begin', 'commit']));
	}

	public function testCredentialConflictRollsBackMember(): void
	{
		$this->assertNull($this->persistWithOwner(99, ['begin', 'rollback']));
	}

	public function testMissingCredentialRollsBackMember(): void
	{
		$this->assertNull($this->persistWithOwner(null, ['begin', 'rollback']));
	}

	public function testMissingCredentialsDoNotCreateMember(): void
	{
		$db = $this->createMock(DatabaseApiInterface::class);
		$db->expects($this->never())->method('transaction');
		$db->expects($this->never())->method('insert');
		$original = Db::$db ?? null;
		Db::$db = $db;

		try {
			$this->assertNull(Credential::registerMember(['passwd' => 'string'], ['passwd' => ''], []));
		} finally {
			if ($original !== null) {
				Db::$db = $original;
			}
		}
	}

	/**
	 * Exercise the persistence boundary without network or mail dependencies.
	 */
	private function persistWithOwner(?int $owner, array $expected_transactions): ?int
	{
		$db = $this->createMock(DatabaseApiInterface::class);
		$transactions = [];
		$db->expects($this->exactly(2))->method('transaction')->willReturnCallback(
			static function (string $type) use (&$transactions): bool {
				$transactions[] = $type;

				return true;
			},
		);
		$db->expects($this->exactly(2))->method('insert')->willReturnOnConsecutiveCalls(42, null);
		$db->expects($this->once())->method('query')->willReturn(new \stdClass());
		$db->method('free_result')->willReturn(true);
		$db->method('fetch_assoc')->willReturn($owner === null ? null : [
			'id_member' => $owner,
			'identifier' => 'identity',
			'secret_data' => '',
		]);
		$original = Db::$db ?? null;
		Db::$db = $db;

		try {
			$result = Credential::registerMember(['passwd' => 'string'], ['passwd' => ''], [[
				'type' => Credential::TYPE_OIDC,
				'provider' => 1,
				'identifier' => 'identity',
				'title' => 'Provider',
				'secret_data' => '',
			]]);
			$this->assertSame($expected_transactions, $transactions);

			return $result;
		} finally {
			if ($original !== null) {
				Db::$db = $original;
			}
		}
	}
}
