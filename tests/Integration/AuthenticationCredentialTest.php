<?php

declare(strict_types=1);

namespace SMF\Tests\Integration;

use PHPUnit\Framework\Attributes\CoversClass;
use SMF\Authentication\Credential;

#[CoversClass(Credential::class)]
final class AuthenticationCredentialTest extends IntegrationTestCase
{
	public function testCredentialOwnershipAndRemoval(): void
	{
		$owner = $this->adminId();
		$other = $owner === 1 ? 2 : 1;
		$identifier = bin2hex(random_bytes(32));
		Credential::add($owner, Credential::TYPE_WEBAUTHN, 0, $identifier, 'Test passkey', '{"key":"test"}');

		$row = Credential::find(Credential::TYPE_WEBAUTHN, 0, $identifier);
		$this->assertNotNull($row);
		$this->assertSame($owner, (int) $row['id_member']);
		$this->assertSame('{"key":"test"}', $row['secret_data']);
		$this->assertSame($owner, Credential::findMember(Credential::TYPE_WEBAUTHN, 0, $identifier));

		// A duplicate identity must not transfer ownership to another account.
		Credential::add($other, Credential::TYPE_WEBAUTHN, 0, $identifier, 'Duplicate', '{}');
		$this->assertSame($owner, Credential::findMember(Credential::TYPE_WEBAUTHN, 0, $identifier));

		// A deletion scoped to a different account must leave the key untouched.
		Credential::remove((int) $row['id_auth'], $other, true);
		$this->assertSame($owner, Credential::findMember(Credential::TYPE_WEBAUTHN, 0, $identifier));

		Credential::remove((int) $row['id_auth'], $owner, true);
		$this->assertNull(Credential::find(Credential::TYPE_WEBAUTHN, 0, $identifier));
		$this->assertSame(0, Credential::findMember(Credential::TYPE_WEBAUTHN, 0, $identifier));
	}
}
