<?php

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SMF\Config;
use SMF\WebAuthn\AuthenticatorData;
use SMF\WebAuthn\CoseKey;
use SMF\WebAuthn\Server;
use SMF\WebAuthn\WebAuthnException;

#[CoversClass(Server::class)]
#[CoversClass(AuthenticatorData::class)]
#[CoversClass(CoseKey::class)]
final class PasskeyCeremonyTest extends TestCase
{
	private array $session;
	private array $settings;
	private string $boardurl;

	protected function setUp(): void
	{
		$this->session = $_SESSION ?? [];
		$this->settings = Config::$modSettings;
		$this->boardurl = Config::$boardurl;
		$_SESSION = [];
		Config::$boardurl = 'https://forum.example';
		Config::$modSettings['webauthn_allow_unverified'] = false;
	}

	protected function tearDown(): void
	{
		$_SESSION = $this->session;
		Config::$modSettings = $this->settings;
		Config::$boardurl = $this->boardurl;
	}

	public function testSignedAssertionSucceedsOnlyOnce(): void
	{
		[$response, $pem] = $this->assertion();
		$result = Server::verifyAssertion($response, $pem, 0);
		$this->assertSame(1, $result['sign_count']);
		$this->assertTrue($result['user_verified']);

		$this->expectException(WebAuthnException::class);
		Server::verifyAssertion($response, $pem, 1);
	}

	#[DataProvider('invalidAssertions')]
	public function testInvalidAssertionConsumesChallenge(string $case): void
	{
		[$response, $pem] = $this->assertion($case);

		try {
			Server::verifyAssertion($response, $pem, 0);
			$this->fail('Invalid assertion was accepted: ' . $case);
		} catch (WebAuthnException) {
			$this->assertArrayNotHasKey('webauthn_login', $_SESSION);
		}
	}

	public static function invalidAssertions(): iterable
	{
		foreach (['origin', 'rp', 'challenge', 'type', 'cross-origin', 'presence', 'verification', 'signature', 'expired', 'purpose'] as $case) {
			yield $case => [$case];
		}
	}

	/**
	 * Generates a real signature, without depending on a browser or device.
	 * For negative cases, only the property under test is changed.
	 */
	private function assertion(string $case = ''): array
	{
		if (!\extension_loaded('openssl')) {
			self::markTestSkipped('OpenSSL is required for passkey signature tests.');
		}

		$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
		$this->assertNotFalse($key);
		$details = openssl_pkey_get_details($key);
		$this->assertNotFalse($details);
		$options = Server::requestOptions([], $case === 'purpose' ? 'credentials' : 'login');
		$challenge = $case === 'challenge' ? Server::base64UrlEncode(random_bytes(32)) : $options['challenge'];

		$client = json_encode([
			'type' => $case === 'type' ? 'webauthn.create' : 'webauthn.get',
			'origin' => $case === 'origin' ? 'https://other.example' : 'https://forum.example',
			'challenge' => $challenge,
			'crossOrigin' => $case === 'cross-origin',
		], JSON_THROW_ON_ERROR);

		$flags = match ($case) {
			'presence' => 0x04,
			'verification' => 0x01,
			default => 0x05,
		};
		$data = hash('sha256', $case === 'rp' ? 'other.example' : 'forum.example', true) . \chr($flags) . pack('N', 1);

		$this->assertTrue(openssl_sign($data . hash('sha256', $client, true), $signature, $key, OPENSSL_ALGO_SHA256));

		if ($case === 'signature') {
			$signature = 'invalid';
		}

		if ($case === 'expired') {
			$_SESSION['webauthn_login']['created'] = time() - Server::CHALLENGE_LIFETIME - 1;
		}

		return [[
			'authenticatorData' => Server::base64UrlEncode($data),
			'clientDataJSON' => Server::base64UrlEncode($client),
			'signature' => Server::base64UrlEncode($signature),
		], $details['key']];
	}
}
