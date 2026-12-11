<?php

/**
 * Simple Machines Forum (SMF)
 *
 * @package SMF
 * @author Simple Machines https://www.simplemachines.org
 * @copyright 2026 Simple Machines and individual contributors
 * @license https://www.simplemachines.org/about/smf/license.php BSD
 *
 * @version 3.0 Alpha 4
 */

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use SMF\WebAuthn\AuthenticatorData;
use SMF\WebAuthn\Cbor;
use SMF\WebAuthn\CoseKey;
use SMF\WebAuthn\WebAuthnException;

#[CoversClass(Cbor::class)]
#[CoversClass(AuthenticatorData::class)]
#[CoversClass(CoseKey::class)]
final class WebAuthnValidationTest extends TestCase
{
	public function testDuplicateMapKeyIsRejected(): void
	{
		$this->expectException(WebAuthnException::class);
		Cbor::decodeAll("\xa2\x01\x02\x01\x03");
	}

	public function testExcessiveNestingIsRejected(): void
	{
		$this->expectException(WebAuthnException::class);
		Cbor::decodeAll(str_repeat("\x81", 40) . "\x00");
	}

	public function testUnsupportedTagIsRejected(): void
	{
		$this->expectException(WebAuthnException::class);
		Cbor::decodeAll("\xc0\x00");
	}

	public function testBackupStateRequiresEligibility(): void
	{
		$this->expectException(WebAuthnException::class);
		new AuthenticatorData(str_repeat("\x00", 32) . "\x11" . pack('N', 0));
	}

	public function testTrailingDataIsRejected(): void
	{
		$this->expectException(WebAuthnException::class);
		new AuthenticatorData(str_repeat("\x00", 32) . "\x01" . pack('N', 0) . "\x00");
	}

	public function testExtensionsMustBeAMap(): void
	{
		$this->expectException(WebAuthnException::class);
		new AuthenticatorData(str_repeat("\x00", 32) . "\x81" . pack('N', 0) . "\x80");
	}

	public function testValidEmptyExtensions(): void
	{
		$data = new AuthenticatorData(str_repeat("\x00", 32) . "\x81" . pack('N', 7) . "\xa0");
		$this->assertTrue($data->userPresent());
		$this->assertSame(7, $data->sign_count);
	}

	public function testWeakRsaKeyIsRejected(): void
	{
		$this->expectException(WebAuthnException::class);
		new CoseKey("\xa4\x01\x03\x03\x39\x01\x00\x20\x41\x03\x21\x41\x03");
	}
}
