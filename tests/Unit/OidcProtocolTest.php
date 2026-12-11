<?php

declare(strict_types=1);

namespace SMF\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SMF\Authentication\OidcClient;
use SMF\Authentication\Provider;

#[CoversClass(OidcClient::class)]
final class OidcProtocolTest extends TestCase
{
	public function testAuthorizationRequestUsesPkceAndFreshState(): void
	{
		$client = $this->client();
		$first = $client->beginAuthorization('', true);
		$second = $client->beginAuthorization('', true);
		$this->assertNotNull($first);
		$this->assertNotNull($second);
		parse_str((string) parse_url($first['url'], PHP_URL_QUERY), $query);
		$this->assertSame('code', $query['response_type']);
		$this->assertSame('S256', $query['code_challenge_method']);
		$this->assertSame('login', $query['prompt']);
		$this->assertSame('0', $query['max_age']);
		$this->assertSame($first['state']['nonce'], $query['nonce']);
		$this->assertSame($first['state']['state'], $query['state']);
		$this->assertSame(OidcClient::base64UrlEncode(hash('sha256', $first['state']['verifier'], true)), $query['code_challenge']);
		$this->assertArrayNotHasKey('code_verifier', $query);
		$this->assertArrayNotHasKey('client_secret', $query);
		$this->assertNotSame($first['state']['state'], $second['state']['state']);
		$this->assertNotSame($first['state']['nonce'], $second['state']['nonce']);
		$this->assertNotSame($first['state']['verifier'], $second['state']['verifier']);
	}

	public function testValidClaimsAreAccepted(): void
	{
		$client = $this->client();
		$check = new \ReflectionMethod($client, 'claimsAreAcceptable');
		$this->assertTrue($check->invoke($client, $this->claims(), ['nonce' => 'expected']));
	}

	#[DataProvider('invalidClaims')]
	public function testInvalidClaimsAreRejected(array $changes): void
	{
		$client = $this->client();
		$check = new \ReflectionMethod($client, 'claimsAreAcceptable');
		$this->assertFalse($check->invoke($client, array_replace($this->claims(), $changes), ['nonce' => 'expected']));
	}

	public static function invalidClaims(): iterable
	{
		yield 'issuer' => [['iss' => 'https://wrong.example']];
		yield 'audience' => [['aud' => 'another-client']];
		yield 'authorized party' => [['aud' => ['forum', 'another-client'], 'azp' => 'another-client']];
		yield 'expiry' => [['exp' => 1]];
		yield 'missing expiry' => [['exp' => null]];
		yield 'nonce' => [['nonce' => 'different']];
		yield 'missing nonce' => [['nonce' => null]];
	}

	private function claims(): array
	{
		return [
			'iss' => 'https://issuer.example',
			'sub' => 'member',
			'aud' => 'forum',
			'iat' => time(),
			'exp' => time() + 300,
			'nonce' => 'expected',
		];
	}

	private function client(): OidcClient
	{
		$provider = new class extends Provider {
			public function redirectUri(): string
			{
				return 'https://forum.example/index.php?action=authext;sa=callback;provider=1';
			}
		};
		$provider->id = 1;
		$provider->issuer = 'https://issuer.example';
		$provider->client_id = 'forum';
		$provider->client_secret = 'test-secret';

		return new class($provider) extends OidcClient {
			public function discover(bool $force = false): array
			{
				return [
					'issuer' => 'https://issuer.example',
					'authorization_endpoint' => 'https://issuer.example/authorize',
					'token_endpoint' => 'https://issuer.example/token',
				];
			}
		};
	}
}
