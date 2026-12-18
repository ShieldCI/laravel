<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Support;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Http;
use JsonSerializable;
use LogicException;
use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrayDimFetch;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\InterpolatedStringPart;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\InterpolatedString;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ReflectionClass;
use ShieldCI\Analyzers\Security\DebugModeAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\ParseFailureCause;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Results\AnalysisResult;
use ShieldCI\AnalyzersCore\ValueObjects\CodeSnippet;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\AnalyzersCore\ValueObjects\Location;
use ShieldCI\AnalyzersCore\ValueObjects\ParseFailure;
use ShieldCI\Enums\SuppressionType;
use ShieldCI\Support\Reporter;
use ShieldCI\Support\ReportRedactor;
use ShieldCI\Support\SourceRedactor;
use ShieldCI\Support\TextRedactor;
use ShieldCI\Tests\TestCase;
use ShieldCI\ValueObjects\AnalysisReport;
use ShieldCI\ValueObjects\SuppressionRecord;
use Symfony\Component\Finder\Finder;

/**
 * Covers what Reporter::toApi() hides from an uploaded report, and what it must leave alone.
 */
class ReportRedactionTest extends TestCase
{
    private const STRIPE = 'sk_test_4eC39HqLyjWDarjtT1zdp7dc';

    /**
     * @test
     *
     * @dataProvider sourceHoldingSecrets
     *
     * @param  list<string>  $lines
     * @param  list<string>  $secrets
     * @param  list<string>  $kept
     */
    #[Test]
    #[DataProvider('sourceHoldingSecrets')]
    public function it_hides_secrets_in_snippets(string $file, array $lines, array $secrets, array $kept = []): void
    {
        $uploaded = $this->uploadedLines($lines, $file);
        $text = implode("\n", $uploaded);

        $this->assertSame(array_keys($this->numbered($lines)), array_keys($uploaded));

        foreach ($secrets as $secret) {
            $this->assertStringContainsString($secret, implode("\n", $lines), 'The fixture does not hold the secret.');
            $this->assertStringNotContainsString($secret, $text);
        }

        foreach ($kept as $fragment) {
            $this->assertStringContainsString($fragment, $text);
        }
    }

    /**
     * @return array<string, array{0: string, 1: list<string>, 2: list<string>, 3?: list<string>}>
     */
    public static function sourceHoldingSecrets(): array
    {
        $php = 'app/Service.php';

        return [
            'env default' => [$php, ["    'password' => env('DB_PASSWORD', 'realdefault'),"], ['realdefault'], ["    'password' => env('DB_PASSWORD', '"]],
            'config default' => [$php, ["\$x = config('services.stripe.secret', 'plainsecret');"], ['plainsecret'], ['services.stripe.secret']],
            'bearer token argument' => [$php, ["Http::withToken('abc123def456ghi789')->get(\$url);"], ['abc123def456ghi789'], ['Http::withToken(', ')->get($url);']],
            'word token argument' => [$php, ["Http::withToken('sunshine')->get(\$url);"], ['sunshine']],
            'basic auth arguments' => [$php, ["Http::withBasicAuth('user', 'p4ssw0rd9')"], ['p4ssw0rd9'], ['Http::withBasicAuth(']],
            'define' => [$php, ["define('DB_PASSWORD', 'x9y8z7w6');"], ['x9y8z7w6'], ["define('DB_PASSWORD', "]],
            'pdo password' => [$php, ["new PDO('mysql:host=x', 'root', 'pa55word')"], ['pa55word'], ["new PDO('mysql:host=x', 'root', "]],
            'pdo across lines' => [$php, ['$db = new PDO(', "    'mysql:host=x',", "    'root',", "    'pa55word',", ');'], ['pa55word'], ["    'mysql:host=x',"]],
            'value on the next line' => [$php, ["    'password' =>", "        'hunter',", "    'name' => 'bob',"], ['hunter'], ["    'name' => 'bob',"]],
            'variable' => [$php, ['$password = "hunter";'], ['hunter'], ['$password = "']],
            'variable after an unbalanced quote' => [$php, ["end of a string';", "\$password = 'hunter';"], ['hunter']],
            'property' => [$php, ["    protected string \$apiKey = 'plainvalue';"], ['plainvalue'], ['protected string $apiKey = ']],
            'assigned property' => [$php, ["\$this->client->secret = 'plainvalue';"], ['plainvalue']],
            'constant' => [$php, ["    private const API_TOKEN = 'plainvalue';"], ['plainvalue'], ['private const API_TOKEN = ']],
            'array element' => [$php, ["\$config['password'] = 'hunter';"], ['hunter'], ["\$config['password'] = "]],
            'environment superglobal' => [$php, ["\$_ENV['DB_PASSWORD'] ??= 'hunter';"], ['hunter']],
            'named argument' => [$php, ["new Client(url: 'https://x.test', password: 'hunter')"], ['hunter'], ["url: 'https://x.test'"]],
            'setter' => [$php, ["\$client->setApiKey('plainvalue');"], ['plainvalue']],
            'key and value arguments' => [$php, ["Config::set('services.stripe.secret', 'plainvalue');"], ['plainvalue'], ['services.stripe.secret']],
            'header arguments' => [$php, ["\$r->withHeader('Authorization', 'Custom plainvalue')"], ['plainvalue']],
            'hashed literal' => [$php, ["'password' => Hash::make('hunter'),", "\$h = bcrypt('sunshine');"], ['hunter', 'sunshine'], ['Hash::make(', 'bcrypt(']],
            'comparison' => [$php, ["if (\$request->token === 'letmein') {", "if ('opensesame' === \$password) {"], ['letmein', 'opensesame'], ['if ($request->token === ', ' === $password) {']],
            'ternary' => [$php, ["\$password = \$live ? 'hunter' : 'sunshine';"], ['hunter', 'sunshine'], ['$password = $live ? ']],
            'null coalescing' => [$php, ["\$token = \$given ?? 'plainvalue';"], ['plainvalue'], ['$token = $given ?? ']],
            'concatenation' => [$php, ["\$password = 'hun'.'ter'.\$x;"], ['hun', 'ter'], ['.$x;']],
            'list under a key' => [$php, ["'auth' => ['bob', 'hunter'],"], ['hunter']],
            'number' => [$php, ["'password' => 12345678,"], ['12345678']],
            'heredoc' => [$php, ['$secret = <<<EOT', '  first line', "\tsecond line", '  EOT;', '$a = 1;'], ['first line', 'second line'], ['$secret = <<<EOT', "\t", '$a = 1;']],
            'env text in a heredoc' => [$php, ['$env = <<<ENV', 'APP_NAME=Shop', 'DB_PASSWORD=hunter', 'ENV;'], ['hunter'], ['APP_NAME=Shop', 'DB_PASSWORD=']],
            'window starting inside a heredoc' => [$php, ['APP_NAME=Shop', 'DB_PASSWORD=hunter', 'ENV;'], ['hunter']],
            'interpolated url' => [$php, ['$dsn = "mysql://root:pa55word@{$host}/db";'], ['pa55word'], ['@{$host}/db";']],
            'interpolated secret' => [$php, ['$token = "{$prefix}plainvalue";'], ['plainvalue'], ['{$prefix}']],
            'authorization header' => [$php, ["'Authorization' => 'Bearer plainvalue',"], ['plainvalue'], ["'Authorization' => 'Bearer "]],
            'url userinfo' => [$php, ["\$url = 'https://deploy:Hunter2Pass@staging.acme.test/hook';"], ['Hunter2Pass'], ['staging.acme.test/hook']],
            'known prefixes' => [$php, ["foo('".self::STRIPE."', 'AKIAIOSFODNN7EXAMPLE', 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ012345');"], [self::STRIPE, 'IOSFODNN7EXAMPLE', 'aBcDeFgHiJkLmNoPqRsTuVwXyZ012345']],
            'random positional literal' => [$php, ["\$client->boot('kJ83hdQ0zLm29XvbT5');"], ['kJ83hdQ0zLm29XvbT5'], ['$client->boot(']],
            'random hexadecimal literal' => [$php, ["return '9f8e7d6c5b4a39281706f5e4d3c2b1a0';"], ['9f8e7d6c5b4a39281706f5e4d3c2b1a0']],
            'password shaped literal' => [$php, ["\$this->signIn('bob', 'P@ssw0rd!2024');"], ['P@ssw0rd!2024']],
            'stripe key cut short' => [$php, ["\$s = new StripeClient('sk_test_4eC39HqLy"], ['4eC39HqLy'], ['$s = new StripeClient(']],
            'url cut short' => [$php, ["\$dsn = 'mysql://user:pa55wor"], ['pa55wor']],
            'aws key cut short' => [$php, ["\$k = 'AKIAIOSFODNN7ABC"], ['IOSFODNN7ABC']],
            'lines after a cut string' => [$php, ["\$a = 'this line was cut", "    'password' =>", "        'hunter',"], ['hunter']],
            'comment' => [$php, ['// old password: hunter2secret'], ['hunter2secret'], ['// old password: ']],
            'comment with a word' => [$php, ['// old password: sunshine'], ['sunshine']],
            'comment without a separator' => [$php, ['// prod key is zq8Kx92LmNop', '# the password is hunter2secret'], ['zq8Kx92LmNop', 'hunter2secret'], ['// prod key is ']],
            'commented out code' => [$php, ["    // 'password' => env('DB_PASSWORD', 'realdefault'),", "/* \$secret = 'plainvalue'; */"], ['realdefault', 'plainvalue'], ["// 'password' => env('DB_PASSWORD'"]],
            'docblock tail' => [$php, [' * @example login with password=hunter2', ' */', 'public function x()'], ['hunter2'], [' * @example', ' */', 'public function x()']],
            'pem block' => [$php, ["\$key = '-----BEGIN RSA PRIVATE KEY-----", 'MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn', 'ygWyF8PbnGy0AHB7MhgHcTz6sE2I', "-----END RSA PRIVATE KEY-----';"], ['MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn', 'ygWyF8PbnGy0AHB7MhgHcTz6sE2I']],
            'pem body alone' => [$php, ['MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfnygWyF8PbnGy0AHB7MhgHcTz6sE2IyYbab'], ['MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn']],
            'pem end alone' => [$php, ['aaaabbbbccccddddeeeeffffgggg', 'x9Kf3w==', '-----END RSA PRIVATE KEY-----'], ['aaaabbbbccccddddeeeeffffgggg', 'x9Kf3w==']],
            'env file' => ['.env.example', ['APP_NAME=Shop', 'APP_KEY=base64:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=', 'DB_PASSWORD=hunter', 'AWS_SECRET_ACCESS_KEY="plain value"', 'export API_TOKEN=plainvalue', '#MAIL_PASSWORD=sunshine', 'STRIPE_KEY=plainkey'], ['c2VjcmV0', 'hunter', 'plain value', 'plainvalue', 'sunshine', 'plainkey'], ['APP_NAME=Shop', 'DB_PASSWORD=', 'AWS_SECRET_ACCESS_KEY=']],
            'ini file' => ['php.ini', ['[db]', 'password = hunter'], ['hunter'], ['[db]', 'password = ']],
            'yaml file' => ['docker-compose.yml', ['services:', '  db:', '    password: hunter', '    image: mysql:8'], ['hunter'], ['    password: ', '    image: mysql:8']],
            'json file' => ['config.json', ['{', "\t\"password\": \"hunter\",", "\t\"name\": \"shop\"", '}'], ['hunter'], ["\t\"password\": \"", "\t\"name\": \"shop\""]],
            'javascript' => ['resources/js/app.js', ["const apiKey = 'plainvalue';", "axios({ headers: { token: 'sunshine' } })"], ['plainvalue', 'sunshine'], ['const apiKey = ']],
            'blade' => ['resources/views/a.blade.php', ['<div data-api-key="plainvalue">', "@php \$token = 'sunshine'; @endphp", '<input type="password" value="hunter">'], ['plainvalue', 'sunshine', 'hunter'], ['<div data-api-key="']],
            'list of secrets' => [$php, ["const PASSWORDS = ['hunter', 'sunshine'];"], ['hunter', 'sunshine']],
            'option constant' => [$php, ["curl_setopt(\$ch, CURLOPT_USERPWD, 'bob:hunter');"], ['hunter'], ['CURLOPT_USERPWD']],
            'comparison with a lookup' => [$php, ["return 'hunter' === \$request->input('password');"], ['hunter'], ["=== \$request->input('password');"]],
            'notes' => [$php, ["// use password 'hunter' for tests", '// admin:letmein2go', '// pwd sunshine22'], ['hunter', 'letmein2go', 'sunshine22']],
            'sql account' => [$php, ["\$db->query(\"CREATE USER shop IDENTIFIED BY 'hunter'\");"], ['hunter'], ['CREATE USER shop IDENTIFIED BY']],
            'value after a comment' => [$php, ["'password' => // until March", "    'hunter',"], ['hunter'], ['// until March']],
            'bearer comparison' => [$php, ["if (\$request->bearerToken() !== 'my-cron-token-2024') {"], ['my-cron-token-2024']],
            'basic auth comparison' => [$php, ["if (\$request->getUser() !== 'admin' || \$request->getPassword() !== 'Sunshine') {"], ['Sunshine']],
            'php auth pw' => [$php, ["if (\$_SERVER['PHP_AUTH_PW'] != 'sunshine1') {"], ['sunshine1']],
            'default password of an ini file' => ['php.ini', ['mysqli.default_pw = letmein'], ['letmein'], ['mysqli.default_pw = ']],
            'password between interpolated parts' => [$php, ['$url = "https://{$user}:hunter@{$host}/x";'], ['hunter'], ['"https://{$user}:']],
            'match arms' => [$php, ['$apiKey = match (app()->environment()) {', "    'production', 'staging' => 'acme-prod-key',", "    default => 'acme-dev-key',", '};'], ['acme-prod-key', 'acme-dev-key'], ["    'production', 'staging' => "]],
            'match arms under a key' => [$php, ["'password' => match (\$env) { 'production' => 'acme-prod-pw1', },", "'name' => 'shop',"], ['acme-prod-pw1'], ["'name' => 'shop',"]],
            'named env default' => ['config/services.php', ["'password' => env('DB_PASSWORD', default: 'sunshine1'),"], ['sunshine1']],
            'named arguments' => [$php, ["\$x = env(key: 'DB_PASSWORD', default: 'letmein');", "\$h = Hash::make(value: 'opensesame');", "\$y = Env::get('API_TOKEN', 'sunshine');"], ['letmein', 'opensesame', 'sunshine'], ["env(key: 'DB_PASSWORD', default: "]],
            'after a close tag' => ['resources/views/a.php', ["<?php endif; ?> <script>const apiKey = 'sk_test_4eC39HqLyjWDarjtT1zdp7dc';</script>"], ['4eC39HqLyj'], ['<?php endif; ?> <script>const apiKey = ']],
            'markup after a close tag' => ['resources/views/a.php', ['<?= csrf_field() ?><input name="k" value="AKIAIOSFODNN7EXAMPLE"><a href="https://u:pa55word@h.test">', "// close ?> 'password' => 'letmein',"], ['IOSFODNN7EXAMPLE', 'pa55word', 'letmein'], ['<input name="k" value="', '@h.test">']],
            'appended query value' => [$php, ["\$url = \$base.'?api_key='.'sunshine1';"], ['sunshine1']],
            'appended to a url or a header' => [$php, ["get(\"https://api.acme.test/v1?token=\".'letmein'.'&page=first');", "\$h = ['Authorization: Bearer '.'opensesame'];"], ['letmein', 'opensesame'], ["'&page=first'", "'Authorization: Bearer '"]],
            'redis auth method' => [$php, ["\$redis->auth('sunshine1');"], ['sunshine1']],
            'services key' => ['config/services.php', ["'key' => 'acme-maps-key-2024',"], ['acme-maps-key-2024']],
            'key beside a secret' => [$php, ["'credentials' => [", "    'key' => 'mykeyword',", "    'secret' => env('AWS_SECRET'),", '],', "['secret' => \$s, 'key' => 'otherword'],"], ['mykeyword', 'otherword']],
            'pem body without its end' => [$php, ['MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfnygWyF8PbnGy0AHB7MhgHcTz6sE2IyYbab', 'x9Kf3wAbCd=='], ['x9Kf3wAbCd']],
            'constant in an array shape' => [$php, ["/** @var array{user: string, password: 'ArrPass99x'} \$a */"], ['ArrPass99x'], ['array{user: string, password: ']],
            'template after an apostrophe' => ['resources/views/a.blade.php', ["<p>Don't share it</p>", "@php \$apiKey = \$live ? 'acme-live-key' : 'acme-test-key'; @endphp"], ['acme-live-key', 'acme-test-key'], ["<p>Don't share it</p>", '@php $apiKey = $live ? ']],
            'random value in a heredoc' => [$php, ['$help = <<<XML', '  <key>kJ83hdQ0zLm29XvbT5</key>', 'XML;'], ['kJ83hdQ0zLm29XvbT5'], ['  <key>']],
            'code before a comment' => [$php, ["\$password = 'hunter';", '$a = 1; /* one */', '$b = 2; */'], ['hunter'], ['$a = 1; /* one */']],
            'prose inside an open string' => [$php, ['$help = "Log in as admin', 'The password is hunter2secret.', '";'], ['hunter2secret'], ['The password is ']],
            'word in a block comment' => [$php, ['/*', '  old password: sunshine', '*/', '$a = 1;'], ['sunshine'], ['  old password: ']],
            'secret over several lines' => [$php, ['$password = "correct horse', "\tbattery staple\";", "\$name = 'bob';"], ['correct horse', 'battery staple'], ["\t", "\$name = 'bob';"]],
            'text inside an open string' => [$php, ['$help = "Connect to', 'mysql://root:hunter@db/shop or with', self::STRIPE, '";'], ['hunter', self::STRIPE], ['@db/shop or with']],
            'encoded after a header' => [$php, ["curl_setopt(\$c, CURLOPT_HTTPHEADER, ['Authorization: Basic '.base64_encode('merchant_01:Kw8x2pQ9'),", "    'Authorization: Bearer '.(\$token ?: 'fallbackword')]);"], ['merchant_01', 'Kw8x2pQ9', 'fallbackword'], ["'Authorization: Basic '.base64_encode("]],
            'request key' => [$php, ["if (\$request->get('key') !== 'mycron-2024') {", "abort_unless(request('cron_key') === 'mycron-2025', 403);", "if ('mycron-2026' === \$request->key || \$_GET['key'] == 'mycron-2027') {"], ['mycron-2024', 'mycron-2025', 'mycron-2026', 'mycron-2027'], ["\$request->get('key') !== "]],
            'random services key' => ['config/services.php', ["'key' => 'SomeRandomString2WithManyCharacters',"], ['SomeRandomString2WithManyCharacters']],
            'appended assignment' => [$php, ["\$password .= 'hunter';"], ['hunter'], ['$password .= ']],
            'array call' => [$php, ["'password' => array('hunter', 12345678),"], ['hunter', '12345678'], ["'password' => array("]],
            'binary string' => [$php, ["\$password = b'hunter';"], ['hunter'], ["\$password = b'"]],
            'after a backtick in an interpolated string' => [$php, ['$count = DB::selectOne("SELECT COUNT(*) AS c FROM `{$table}`")->c;', "Http::withToken('opensesame')->withHeaders(['X-Api-Key' => 'acme-live-2024'])->post('https://deploy:Hunter2Pass@acme.test/hook');"], ['opensesame', 'acme-live-2024', 'Hunter2Pass'], ['$count = DB::selectOne("SELECT COUNT(*) AS c FROM `{$table}`")->c;']],
            'after a template in an attribute' => ['resources/js/a.vue', ['<Link :href="`/users/${user.id}`">View</Link>', '<Maps api-key="sunshine1" />'], ['sunshine1'], ['<Link :href="`/users/${user.id}`">View</Link>', '<Maps api-key="']],
            'comments beside an open string' => [$php, ['// staging login admin:Acme2024live', '// password Acme2025live', 'foo(); // pwd Acme2026live', '$rows = DB::select("', '    SELECT id FROM users', '");'], ['Acme2024live', 'Acme2025live', 'Acme2026live'], ['    SELECT id FROM users']],
            'window starting inside a config comment' => ['config/app.php', ["    | This value is the app's name. Staging login is", '    | admin:Acme2024live', '    |', '    */', '', "    'name' => env('APP_NAME', 'Laravel'),"], ['Acme2024live'], ["    | This value is the app's name. Staging login is", "    'name' => env('APP_NAME', 'Laravel'),"]],
            'typed declarations' => ['resources/js/a.ts', ["const apiKey: string = 'acme-live-2024';", "let token: string | null = 'sunshine';", "private readonly secret: string = 'opensesame';", "function login(password: string = 'hunter') {"], ['acme-live-2024', 'sunshine', 'opensesame', 'hunter'], ['const apiKey: string = ', 'let token: string | null = ']],
            'comparison with a fallback' => [$php, ["if ((\$_GET['token'] ?? '') !== 'acme-live-2024') {", "\$a = (\$data['secret'] ?? null) !== 'sunshine';", "\$b = (\$request->token ?? '') !== 'opensesame' || (\$_SERVER['HTTP_X_TOKEN'] ?? '') !== 'letmein';"], ['acme-live-2024', 'sunshine', 'opensesame', 'letmein'], ["if ((\$_GET['token'] ?? '') !== "]],
            'comparison with a trimmed value' => [$php, ["if (trim(\$request->token) !== 'sunshine' || trim((string) \$request->header('X-Api-Key')) !== 'opensesame') {"], ['sunshine', 'opensesame']],
            'settings rows' => [$php, ["Setting::create(['key' => 'smtp_password', 'value' => 'acme-live-2024']);", "['name' => 'api_token', 'value' => 'sunshine', 'type' => 'string'],", "Setting::updateOrCreate(['key' => 'mail_password'], ['value' => 'opensesame']);"], ['acme-live-2024', 'sunshine', 'opensesame'], ["['key' => 'smtp_password', 'value' => ", "'type' => 'string'],"]],
            'after an expression holding a quote' => ['resources/js/a.js', ["const r = /['\"]/g; const apiSecret = 'sunshine';", "const token = x.replace(/'/g, '') || 'opensesame';"], ['sunshine', 'opensesame'], ["const r = /['\"]/g; const apiSecret = "]],
            'argument after an attribute' => [$php, ["connect(fn (#[A] \$x) => 1, 'shop', 'hunter');"], ['hunter'], ["'shop', "]],
            'argument after a cut interpolation' => [$php, ['Hash::make("{$', "    'hunter');"], ['hunter']],
            'argument inside an interpolation' => [$php, ['$a = "{$f(function () { return 1; }, password: \'hunter\')} b";'], ['hunter'], ["return 1; }, password: '"]],
            'middle of a config comment' => ['config/app.php', ['    | Staging login is', '    | admin:Acme2024live', '    |'], ['Acme2024live']],
            'cast in a comparison' => [$php, ["if ('hunter' === (string) \$request->token) {"], ['hunter']],
            'password in a translation' => ['lang/en/auth.php', ["'password' => 'hunter2go',"], ['hunter2go']],
            'passphrase' => [$php, ["'password' => 'correct horse battery',", "'password' => 'please let me in',", "'password' => 'must be hunter2go',"], ['correct horse battery', 'please let me in', 'hunter2go']],
            'url userinfo in markup' => ['resources/views/a.blade.php', ['<p>git clone https://deploy:opensesame@git.acme.test/shop.git</p> <b>Next</b>', '{{-- https://shop:sunshine@h.test --}}', '<!-- https://shop:letmein@h.test -->'], ['opensesame', 'sunshine', 'letmein'], ['@git.acme.test/shop.git</p> <b>Next</b>', '@h.test --}}', '@h.test -->']],
            'url userinfo outside quotes' => ['resources/js/a.vue', ['<code>https://deploy:opensesame@acme.test/hook</code>', '  background: url(https://shop:sunshine@cdn.acme.test);'], ['opensesame', 'sunshine'], ['@acme.test/hook</code>', '@cdn.acme.test);']],
            'url userinfo in a heredoc' => [$php, ['APP_NAME=Shop', 'DATABASE_URL=mysql://shop:opensesame@db/app', 'MAIL=1'], ['opensesame'], ['APP_NAME=Shop', '@db/app', 'MAIL=1']],
            'url userinfo without a user' => [$php, ["'url' => env('REDIS_URL', 'redis://:opensesame@cache:6379'),", "\$u = 'redis://:sunshine@cache';"], ['opensesame', 'sunshine'], ["env('REDIS_URL', 'redis://", "@cache:6379'),"]],
            'url userinfo without a user in an env file' => ['.env.example', ['REDIS_URL=redis://:opensesame@cache:6379'], ['opensesame'], ['REDIS_URL=redis://', '@cache:6379']],
            'url userinfo without a user in other formats' => ['a.json', ['"url": "redis://:opensesame@cache:6379",', 'url: redis://:sunshine@cache'], ['opensesame', 'sunshine'], ['@cache:6379",']],
            'defaults in an echo' => ['resources/views/a.blade.php', ["<x-map api-key=\"{{ env('MAPS_API_KEY', 'opensesame') }}\" />", "<x-a b=\"{{ config('a.secret', 'hunter2pw') }}\" />", "var key = '{{ env('MAPS_API_KEY', 'sunshine') }}';", "const token = '{{ \$token ?? 'letmein' }}';", "<x-a b=\"{!! config('a.secret', 'dragon') !!}\" /> <x-b token=\"{{ config('a.secret', 'tiger"], ['opensesame', 'hunter2pw', 'sunshine', 'letmein', 'dragon', 'tiger'], ["<x-map api-key=\"{{ env('MAPS_API_KEY', '", "') }}\" />", "var key = '{{ env('MAPS_API_KEY', '", "const token = '{{ \$token ?? '", "' }}';"]],
            'bound attribute' => ['resources/views/a.blade.php', ["<x-a :token=\"\$x ?: 'opensesame'\" :o=\"['password' => 'sunshine']\" />", ":b=\"env('API_KEY', 'letmein')\"", '<!-- password: dragon -->'], ['opensesame', 'sunshine', 'letmein', 'dragon'], [':token="$x ?: \'', ':o="[\'password\' => \'']],
            'text around an echo' => ['resources/views/a.blade.php', ["const token = 'letmein-{{ \$id }}-sunshine';"], ['letmein', 'sunshine'], ['{{ $id }}']],
            'authorization by token' => [$php, ["'Authorization' => 'Token opensesame',"], ['opensesame'], ["'Authorization' => 'Token "]],
            'after a string closed by a colon' => [$php, ["    two' : 'b'; \$password = 'opensesame';"], ['opensesame'], ["    two' : 'b'; \$password = '"]],
            'after a string holding the other quote' => [$php, ["  WHERE a = \"x\" AND b = \"' . \$b . '\"', ['password' => 'opensesame']);"], ['opensesame'], ["' . \$b . '\"', ['password' => '"]],
            'after a string ending in a backslash' => [$php, ["  b\\\\', 'password' => 'opensesame'];"], ['opensesame'], ["', 'password' => '"]],
            'after a string ending in an interpolation' => [$php, ["    WHERE role = 'x' AND name = {\$x[\"a\"]}\"); \$password = 'opensesame';"], ['opensesame'], ["\"); \$password = '"]],
            'after a template ending in an interpolation' => ['resources/js/a.js', ["  \${b} c \"d \${e('f')}`, token: \"opensesame\" });"], ['opensesame'], ['`, token: "', '" });']],
            'password field cut short' => ['resources/views/a.blade.php', ['<input type="password" name="password" value="opensesame'], ['opensesame'], ['<input type="password" name="password" value="']],
            'dollar in json' => ['composer.json', ['"password": "$ecret1", "name": "shop",', '"url": "https://shop:$ecret2@h"'], ['ecret1', 'ecret2'], ['"password": "', '"name": "shop"', '@h"']],
            'dollar in javascript' => ['resources/js/a.js', ['login({ password: "$ecret1", name: "x" });'], ['ecret1'], [', name: "x" });']],
            'dollar in markup' => ['resources/views/a.blade.php', ['<x-map api-key="$unshine" title="b" />'], ['unshine'], ['<x-map api-key="', 'title="b" />']],
            'value before a tag' => ['resources/views/a.blade.php', ['<p>password=opensesame9</p>', '<p>API token: opensesame8</p>'], ['opensesame9', 'opensesame8'], ['<p>password=', '</p>', '<p>API token: ']],
            'phrases naming a key' => [$php, ["'password' => 'open the secret door',", "'password' => 'master key of doom',", "'password' => 'password is dragon',", "'password' => 'my secret pass',", "'password' => 'must be strong',"], ['open the', 'master key', 'is dragon', 'my secret', 'must be']],
            'values shaped like a rule' => [$php, ["'password' => 'same:Dragon9', 'token' => 'size:Dragon8',"], ['Dragon9', 'Dragon8']],
            'expression container' => ['resources/js/a.tsx', ["<Map apiKey={'opensesame'} zoom={3} />", '<Map apiKey={"sunshine"} label={\'x\'} />'], ['opensesame', 'sunshine'], ['<Map apiKey={', ' zoom={3} />', "label={'x'} />"]],
            'known prefixes outside quotes' => ['resources/views/a.blade.php', ['<p>'.self::STRIPE.'</p>', '<td>eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3</td>'], ['4eC39HqLyj', 'hbGciOiJIUzI1NiJ9', 'zdWIiOiIxMjM0In0', 'dozjgNryP4J3'], ['<p>', '</p>', '</td>']],
            'header in a heredoc' => [$php, ['GET /x HTTP/1.1', 'Authorization: Bearer opensesame', 'Authorization: Token hunter2pw'], ['opensesame', 'hunter2pw'], ['Authorization: Bearer ', 'Authorization: Token ']],
            'templates' => ['resources/views/a.blade.php', ["const token = `{{ \$t ?? 'opensesame' }}`;", 'const apiKey = `${prefix}sunshine`;'], ['opensesame', 'sunshine'], ['{{ $t ?? ', '`${prefix}']],
            'comparison with a dollar name' => ['resources/js/a.js', ["if ('opensesame' === \$token) {", 'const apiKey = `${prefix}sunshine`;'], ['opensesame', 'sunshine'], [' === $token) {', '`${prefix}']],
            'dollar in a url' => ['resources/js/a.vue', ['<code>https://shop:$ecret1@acme.test</code>'], ['ecret1'], ['@acme.test</code>']],
            'entry after a question' => ['resources/views/a.blade.php', ['<p>Forgot your password?</p>', '<div x-data="{', "    token: 'opensesame',", '    open: false,', '}">'], ['opensesame'], ["    token: '"]],
            'entry of a component after a question' => ['resources/js/a.vue', ['<p>Are you sure?</p>', '<Login :credentials="{', "    password: 'opensesame',"], ['opensesame'], ["    password: '"]],
            'entry after a case' => ['resources/views/a.blade.php', ['@case(1)', '<p>In any case call us</p>', '<div x-data="{', "    'token': 'opensesame', apiKey: 'sunshine',"], ['opensesame', 'sunshine'], ["    'token': '"]],
            'entry after a ternary cut short' => ['resources/js/a.js', ["const a = b ? 'x'", "    api-key: 'opensesame',"], ['opensesame']],
            'after the end of a string' => [$php, ["'; \$password = 'opensesame'; \$n = 'b';"], ['opensesame'], ["'; \$password = '", "'; \$n = 'b';"]],
            'argument after a ternary cut short' => [$php, ['$x->login(', '  user: $a ? $b', "  password: 'opensesame',"], ['opensesame'], ["  password: '"]],
            'argument of a script after a ternary cut short' => ['resources/js/a.js', ['login(a ? b', " token: 'opensesame')"], ['opensesame'], [" token: '"]],
            'after a lone quote' => ['resources/views/a.blade.php', ["<p>The users' keys</p> <x-map :token=\"'opensesame'\" />", '<p>"</p> <x-map api-key="sunshine" />', '<p>`</p> <x-map api-key="letmein" />'], ['opensesame', 'sunshine', 'letmein'], ["<p>The users' keys</p> <x-map :token=\"'", '<p>"</p> <x-map api-key="', '<p>`</p> <x-map api-key="']],
            'script after a lone apostrophe' => ['resources/js/a.vue', ["<p>The users' keys</p> const apiKey = 'opensesame'", "The users' keys login({ password: 'sunshine' })", "<b>Users'</b> @include('x', ['token' => 'letmein'])"], ['opensesame', 'sunshine', 'letmein'], ["The users' keys login({ password: '"]],
            'echo over several lines' => ['resources/views/a.blade.php', ['<x-map api-key="{{ env(', "    'MAPS_API_KEY',", "    'opensesame'", ') }}" title="Map" />', '<x-b token="sunshine" />'], ['opensesame', 'sunshine'], ['<x-map api-key="{{ env(', "    'MAPS_API_KEY',", ') }}" title="Map" />']],
            'bound attribute over several lines' => ['resources/views/a.blade.php', ['<x-map :options="[', "    'name' => 'bob',", "    'password' => 'opensesame',", ']" api-key="sunshine" />'], ['opensesame', 'sunshine'], ["    'name' => 'bob',", "    'password' => '", ']" api-key="']],
            'previous keys' => ['.env', ['APP_PREVIOUS_KEYS=opensesame9'], ['opensesame9'], ['APP_PREVIOUS_KEYS=']],
            'comment in a view' => ['resources/views/a.blade.php', ['@php # password: opensesame', '# token: sunshine99', '$x = 1; @endphp'], ['opensesame', 'sunshine99'], ['@php # password: ']],
            'commented out setting without a space' => [$php, ['#password: opensesame'], ['opensesame']],
            'private key cut short' => [$php, ['-----BEGIN PRIVATE KEY-----', 'MIIEpAIB', 'aaaabbbb'], ['MIIEpAIB', 'aaaabbbb']],
            'second argument of a setter' => [$php, ["\$ldap->setPassword(\$user, 'opensesame'); use_token(1, 'sunshine');"], ['opensesame', 'sunshine']],
            'comment holding a random path' => [$php, ['/** @see a/kJ83hdQ0zLm29XvbT5/b */', '$a = 1;'], ['kJ83hdQ0zLm29XvbT5'], ['/** @see a/***b */', '$a = 1;']],
            'key in the address of a commit' => [$php, ['// https://acme.test/a/commit/9f8e7d6/kJ83hdQ0zLm29XvbT5'], ['kJ83hdQ0zLm29XvbT5'], ['/commit/9f8e7d6/']],
            'typed constant after text' => ['resources/js/a.vue', ['<p>Are you sure?</p>', "const apiKey: string = 'opensesame'", 'In any case call us', "const apiKey: string = 'sunshine'", '@case(1)', "const apiKey: string = 'letmein'"], ['opensesame', 'sunshine', 'letmein'], ["const apiKey: string = '"]],
            'private field' => ['resources/js/a.js', ["class A { #apiKey = 'opensesame'; }"], ['opensesame'], ["#apiKey = '"]],
            'settings in a view' => ['resources/views/a.blade.php', ['MAPS_API_KEY=opensesame9', 'curl https://acme.test?token=sunshine9&a=1', 'token=letmein99</p>'], ['opensesame9', 'sunshine9', 'letmein99'], ['MAPS_API_KEY=', 'curl https://acme.test?token=', '</p>']],
            'unquoted attribute' => ['resources/views/a.blade.php', ['<x-map zoom=3 api-key=opensesame9 title=b>'], ['opensesame9'], ['<x-map zoom=3 api-key=', ' title=b>']],
            'attribute after an unquoted path' => ['resources/views/a.blade.php', ['<form action=/login data-token="opensesame"></form>', '<a href=/x title="it\'s" data-token="sunshine" src="/img">', '<a href=/x x-data="{ token: \'letmein\' }">b</a>'], ['opensesame', 'sunshine', 'letmein'], ['<form action=/login data-token="', ' title="it\'s" data-token="', '" src="/img">']],
            'component after a path' => ['resources/js/a.vue', ['<p>Path: /login <x-copy token="opensesame" /></p>', "<p>Path: /login <x-copy token='sunshine'></x-copy></p>", "<p>Path: /login <script>login('bob', 'letmein')</script>"], ['opensesame', 'sunshine', 'letmein'], ['<p>Path: /login <x-copy token="']],
            'element after a path' => ['resources/js/a.tsx', ['<p>Path: /login <Copy token="opensesame" /></p>'], ['opensesame'], ['<p>Path: /login <Copy token="', '" /></p>']],
            'script between two paths' => ['resources/js/a.vue', ["<p>(/a) const token = 'opensesame' /b</p>"], ['opensesame'], ["<p>(/a) const token = '", "' /b</p>"]],
            'after an expression' => ['resources/js/a.js', ["const a = /[\"']/; const token = 'opensesame'", "foo(/a\"b/, { token: 'sunshine' })", "x.replace(/</g, '&lt;').replace(/\"/g, ''); token = 'letmein'"], ['opensesame', 'sunshine', 'letmein'], ["const a = /[\"']/; const token = '", "foo(/a\"b/, { token: '", "x.replace(/</g, '&lt;').replace(/\"/g, ''); token = '"]],
            'code in an attribute' => ['resources/views/a.blade.php', ["<div x-data=\"{ password: 'hunter2abc' }\">", "<button @click=\"password = 'opensesame'\">", "<button v-on:click=\"login({ password: 'sunshine' })\">", '<x-map x-api-key="letmein" x-id-token="letmein">'], ['hunter2abc', 'opensesame', 'sunshine', 'letmein'], ["<div x-data=\"{ password: '", "<button @click=\"password = '", "<button v-on:click=\"login({ password: '"]],
            'escaped quotes in an attribute' => ['resources/views/a.blade.php', ['<div x-data="{&quot;token&quot;:&quot;kJ83hdQ0zLm29XvbT5&quot;}">', "<div :a='{&quot;token&quot;:&quot;kJ83hdQ0zLm29XvbT5&quot;}'>"], ['kJ83hdQ0zLm29XvbT5']],
            'echo inside code of an attribute' => ['resources/views/a.blade.php', ['<div x-data="{ apiKey: \'{{ env(\'MAPS_API_KEY\', \'opensesame\') }}\', b: \'c\' }">', '<x-a :b="{ apiKey: \'{!! env("MAPS_API_KEY", "sunshine") !!}\' }">', '<div x-data=\'{ apiKey: "{{ env(\'MAPS_API_KEY\', \'letmein\') }}" }\'>', '<div x-init="initMap(\'{{ config(\'services.maps.key\', \'kJ83hdQ0zLm29XvbT5\') }}\')">'], ['opensesame', 'sunshine', 'letmein', 'kJ83hdQ0zLm29XvbT5'], ['<div x-data="{ apiKey: \'{{ env(\'MAPS_API_KEY\', \'', '\') }}\', b: \'c\' }">', '<x-a :b="{ apiKey: \'{!! env("MAPS_API_KEY", "', '<div x-init="initMap(\'{{ config(\'services.maps.key\', \'']],
            'echo as a value' => ['resources/views/a.blade.php', ['<x-a :api-key="{{ $x ?? \'opensesame\' }}">', '<div x-data="{ apiKey: {{ $x ?? \'sunshine\' }}, id: {{ $id }} }">', '<div x-data="{ token: \'Bearer {{ $x ?? \'letmein\' }}\' }">'], ['opensesame', 'sunshine', 'letmein'], ['<x-a :api-key="{{ $x ?? \'', '\' }}, id: {{ $id }} }">', '{{ $x ?? \'']],
            'after an echo in an attribute' => ['resources/views/a.blade.php', ['<div x-data="{ id: {{ $id }}, password: \'opensesame\' }">', '<div x-data="{ a: \'{{ old(\'a\') }}/{{ $b }}\', {{-- it\'s --}} c: \'@{{ d }}\', password: \'sunshine\' }" data-token="letmein">', '<x-map api-key="welcome1" />'], ['opensesame', 'sunshine', 'letmein', 'welcome1'], ['<div x-data="{ id: {{ $id }}, password: \'', '<div x-data="{ a: \'{{ old(\'a\') }}/{{ $b }}\', {{-- it\'s --}} c: \'@{{ d }}\', password: \'']],
            'echo over several lines in an attribute' => ['resources/views/a.blade.php', ['<div x-data="{ apiKey: \'{{ env(', '    \'MAPS_API_KEY\',', '    \'opensesame\'', ') }}\', token: \'sunshine\' }" data-token="letmein">', '<x-map api-key="welcome1" />'], ['opensesame', 'sunshine', 'letmein', 'welcome1'], ['<div x-data="{ apiKey: \'{{ env(', '    \'MAPS_API_KEY\',', ') }}\', token: \'']],
            'echo inside an attribute over several lines' => ['resources/views/a.blade.php', ['<div x-data="{', '    a: \'{{ old(\'a\') }}\',', '    token: \'{{ $x ?? \'opensesame\' }}\',', '    password: \'sunshine\',', '}" data-token="letmein">'], ['opensesame', 'sunshine', 'letmein'], ['    a: \'{{ old(\'a\') }}\',', '    token: \'{{ $x ?? \'', '}" data-token="']],
            'after an echo over several lines in an attribute' => ['resources/views/a.blade.php', ['<div x-data="{ a: \'{{ old(', "    'a'", ") }}' + 'x', password: 'opensesame' }\">"], ['opensesame'], [") }}' + 'x', password: '"]],
            'default of a JSON body' => [$php, ["\$token = \$request->json('dashboard', 'opensesame');"], ['opensesame'], ["\$token = \$request->json('dashboard', '"]],
            'name made by an echo' => ['resources/views/a.blade.php', ['<div data-{{ $n }}-token="opensesame" b="c">', '<div data-{{ $n }}="x" token="sunshine">', 'window.{{ $v }}={!! json_encode([\'token\' => \'letmein\']) !!};', '<x-a token-{{ $n }}="welcome1">'], ['opensesame', 'sunshine', 'letmein', 'welcome1'], ['<div data-{{ $n }}-token="', '" b="c">', '<div data-{{ $n }}="x" token="', 'window.{{ $v }}={!! json_encode([\'token\' => \'', '<x-a token-{{ $n }}="']],
            'echo beside a caret' => ['resources/views/a.blade.php', ['<p>^~{{ $x }} and {{ $y }}</p>', '<x-a api-key="{{ env("A", "opensesame") }}" b="^!{{ $z }}">', '<div x-data="{ a: \'^~!{{ $x }}^!\', apiKey: \'{{ env(\'A\', \'sunshine\') }}\' }">'], ['opensesame', 'sunshine'], ['<p>^~{{ $x }} and {{ $y }}</p>', '" b="^!{{ $z }}">', 'a: \'^~!{{ $x }}^!\'']],
            'typed constant beside a label' => ['resources/js/a.vue', ['<label>Password:</label>', "const apiKey: string = 'opensesame'", "const token: Ref<'a'> = 'sunshine'", 'const secret: string = {{ $x ?? \'letmein\' }}'], ['opensesame', 'sunshine', 'letmein'], ['<label>Password:</label>', "const apiKey: string = '", "const token: Ref<'a'> = '"]],
            'url around an echo' => ['resources/views/a.blade.php', ['<a href="https://bob:{{ $x }}sunshine@acme.test/a" title="{{ $y }}">', '<a href="https://{{ $x }}:letmein@acme.test/a">', '<a href="https://bob:opensesame{{ $x }}@acme.test/a">'], ['sunshine', 'letmein', 'opensesame'], ['{{ $x }}', '@acme.test/a" title="{{ $y }}">']],
            'comment over several lines' => ['resources/views/a.blade.php', ['{{--', '    password: hunter2pw', '    login({', '        password:', "            'opensesame' })", '--}}', "<b title='{{-- it's", "    'token' => 'sunshine',", "--}}' data-token=\"letmein\">"], ['hunter2pw', 'opensesame', 'sunshine', 'letmein'], ['    login({', "--}}' data-token=\""]],
            'statement after a directive' => ['resources/views/a.blade.php', ['const token = {{ $x }} ||', "    @js('opensesame')", 'var apiKey =', "    @json('sunshine')", 'Password: {{ $x }}', "@json('letmein')", "Password: {{ \$x }} @lang('letmein')", 'login($user,', "    @foo('welcome1'))", '<x-a :token="$x ??', "    @foo('hunter2pw')\">"], ['opensesame', 'sunshine', 'letmein', 'welcome1', 'hunter2pw'], ['const token = {{ $x }} ||', '    @js(']],
            'choice by an echo' => ['resources/views/a.blade.php', ['<p>{{ $a }}{{ $b }}{{ $c }}{{ $d }}{{ $e }}</p>', "<div x-data=\"{ password: {{ \$ok }} ? 'opensesame' : 'sunshine' }\">"], ['opensesame', 'sunshine'], ['<div x-data="{ password: {{ $ok }} ? \'']],
            'echo cut short in an attribute' => ['resources/views/a.blade.php', ['<div x-data="{ apiKey: \'{{ env(\'A\', \'opensesame', '<div x-data="{ a: {{ $b }}, apiKey: {{ env(\'A\', \'sunshine'], ['opensesame', 'sunshine'], ['<div x-data="{ apiKey: \'{{ env(\'A\', \'', '<div x-data="{ a: {{ $b }}, apiKey: {{ env(\'A\', \'']],
            'attribute opened above the window' => ['resources/views/a.blade.php', [') }}\', token: \'opensesame\' }" data-token="sunshine">'], ['opensesame', 'sunshine'], [') }}\', token: \'']],
            'echo inside an attribute of a component' => ['resources/js/a.vue', ['<a @click="login(\'{{ a }}\', { password: \'opensesame\' })" :token="\'sunshine\'">'], ['opensesame', 'sunshine'], ['<a @click="login(\'{{ a }}\', { password: \'']],
            'default of a directive' => ['resources/views/a.blade.php', ['<div x-data="{ token: @json($t ?? \'opensesame\'), secret: @js($t ?? \'sunshine\') }">'], ['opensesame', 'sunshine'], ['<div x-data="{ token: @json($t ?? \'']],
            'call over several lines in an attribute' => ['resources/views/a.blade.php', ['<x-a :token="foo(', '    \'a\',', '    \'opensesame\'', ')" b="c">'], ['opensesame'], [')" b="c">']],
            'setting after a bar in markup' => ['resources/views/a.html', ['| password: opensesame'], ['opensesame'], ['| password: ']],
            'setting after a bar in a style sheet' => ['resources/css/a.css', ['| password: opensesame'], ['opensesame'], ['| password: ']],
            'negated value' => ['.env', ['password=!hunter2abc'], ['hunter2abc'], ['password=']],
            'argument of a static call' => [$php, ["\$token = Crypt::encryptString('hunter2abc');", "\$password = Hash::make('opensesame');", "\$apiKey = Foo::bar('sunshine');", "\$apiKey = ApiKey::where('token', 'letmein');"], ['hunter2abc', 'opensesame', 'sunshine', 'letmein'], ['$token = Crypt::encryptString(', "ApiKey::where('token', "]],
            'windows line endings' => [$php, ["\$password = 'hunter';\r", "\$a = 'b';\r"], ['hunter'], ["';\r", "\$a = 'b';\r"]],
            'invalid utf-8' => [$php, ["\$password = 'hunt\xE9r'; // caf\xE9", "\$b = 'caf\xE9';"], ["hunt\xE9r"], ["// caf\xE9", "\$b = 'caf\xE9';"]],
        ];
    }

    /**
     * A reader that loses track of one string reads every later one inside out, so each form is
     * followed by a line holding a secret and by one that does not.
     *
     * @test
     *
     * @dataProvider stringForms
     */
    #[Test]
    #[DataProvider('stringForms')]
    public function it_keeps_its_place_after_every_form_of_string(string $form): void
    {
        $benign = "\$total = \$row['token'].' of '.\$data->token; \$client->send('bob');";
        $lines = [...explode("\n", $form), "\$password = 'opensesame'; \$name = \"bob\";", $benign, '$password = "hunter";'];
        $last = array_key_last($this->numbered($lines));
        $expected = array_replace($this->numbered($lines), [
            $last - 2 => "\$password = '***'; \$name = \"bob\";",
            $last => '$password = "***";',
        ]);

        $this->assertSame($expected, $this->uploadedLines($lines, 'app/A.php'));

        if (str_ends_with($form, ';')) {
            $lines = explode("\n", $form." \$password = 'opensesame'; \$name = 'bob';");
            $expected = str_replace('opensesame', '***', $lines);

            $this->assertSame($this->numbered($expected), $this->uploadedLines($lines, 'app/A.php'));
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function stringForms(): array
    {
        $forms = [
            "\$a = 'x';", "\$a = 'it\\'s';", "\$a = 'say \"hi';", "\$a = 'a ` b';", "\$a = b'x';", "echo'ok';", "return's';", "\$a = '\\\\';",
            '$a = "x";', '$a = "it\'s {$x}";', '$a = "say \\"{$x}\\"";', '$a = "\'{$x}\'";', '$a = \'"\' . $x . \'"\';', '$a = "\\"{$x}\\"";',
            '$a = "a `{$x}`";', '$a = "a `$x`";', '$a = "`$x` b";', '$a = "`{$x}` and `{$y}`";', '$a = "a ` {$x}";', '$a = "${x}`";',
            '$a = "$x[0] $x[key] $x->y";', '$a = "{$x[\'a\']} {$x["b"]}`";', '$a = "{$x["a{$b}"]}\'";', '$a = b"a{$x}";', '$a = B"$x";',
            '$a = "{$f(function () { return 1; })} b";', '$a = "{$x->map(fn ($y) => "`{$y}`")}";', '$a = "\\{$x}";', '$a = "$";', '$a = "{$x}:{$y}";',
            '$a = "{$', '$a = "`{$x->', '$a = "{$x[\'a\']} {$x["', '$a = "c{$d', '$a = $x["',
            '$a = `ls`;', '$a = `ls {$x}`;', '$a = `ls "{$x}"`;', '$a = `ls "$x" \'$y\'`;', '$a = `a \\` {$x}`;',
            "\$a = <<<EOT\n  it's {\$x} \"quoted\" `{\$y}`\n  EOT;", "\$a = <<<\"EOT\"\n\"{\$x}\nEOT;", "\$a = <<<'EOT'\n  it's \$x ` \"\n  EOT;", "f(<<<A\nusers' {\$x}\nA, 1);",
            "\$a = 'one\n two';", "\$a = \"one\n {\$x} two\";", "\$a = \"one `{\$x}`\n two `\$y`\";",
            "// don't", "# users' \"list", "\$a = 1; // the users' `x", "/* it's \"x */", "/*\n | users' \"x `\n */", "/**\n * users' {@see x}\n */", "\$a = 1; /* users' */",
            '?>', "?> users' <?php", '<?= $x ?>', '<?= "`{$x}`" ?>', '// a ?> <b title="x">', "<p>Don't</p>", "<p>The users' list</p>", '<a :href="`/x/${y.id}`">z</a>',
            '{{ "`{$x}`" }}', "{{-- users' --}}", "@if (\$a == 'x')", "const a = `x \${y} 'z'`;", 'const a = {b: `${c}`, d: "${e}"};',
            "#[A('x')]", '#[A("{$x}`")]', "\$a = \$x ? 'b' : \"c{\$d}\";", '$a = $x?->b?->c("`$d`");', "\$a = [\"`{\$x}`\" => '`'];", '$a = fn (): string => "`{$x}`";',
        ];

        return array_combine($forms, array_map(static fn (string $form): array => [$form], $forms));
    }

    /** @test */
    #[Test]
    public function it_keeps_the_markup_after_a_hidden_query_value(): void
    {
        $this->assertSame(
            [11 => '<p>https://x.test/?token=***</p><b>next</b>'],
            $this->uploadedLines(['<p>https://x.test/?token=letmein</p><b>next</b>'], 'resources/views/a.blade.php')
        );
    }

    /** @test */
    #[Test]
    public function it_ends_the_state_of_an_attribute_with_its_tag(): void
    {
        $lines = ['<x-foo', '  secret="opensesame"', '/>', "@push('scripts')", '<x-b token="opensesame">', "@push('scripts')"];

        $this->assertSame($this->numbered(str_replace('opensesame', '***', $lines)), $this->uploadedLines($lines, 'resources/views/a.blade.php'));
    }

    /** @test */
    #[Test]
    public function it_reads_a_line_that_holds_line_breaks(): void
    {
        $this->assertSame(
            [11 => "\$a = 1;\n\$password = '***';\n\$b = 2;", 12 => '$c = 3;'],
            $this->uploadedLines(["\$a = 1;\n\$password = 'hunter';\n\$b = 2;", '$c = 3;'], 'app/A.php')
        );
    }

    /** @test */
    #[Test]
    public function it_withholds_what_fails_with_an_error(): void
    {
        $source = (new ReflectionClass(SourceRedactor::class))->newInstanceWithoutConstructor();
        $report = (new ReflectionClass(ReportRedactor::class))->newInstanceWithoutConstructor();

        $this->assertSame([3 => TextRedactor::WITHHELD, 4 => TextRedactor::WITHHELD], $source->redact([3 => "\$password = 'hunter';", 4 => '// hunter']));
        $this->assertSame(
            ['error_message' => TextRedactor::WITHHELD, 'metadata' => ['app_url' => TextRedactor::WITHHELD, 'git_branch' => TextRedactor::WITHHELD]],
            $report->redact(['error_message' => 'hunter', 'metadata' => ['app_url' => 'hunter', 'git_branch' => 'hunter']])
        );
    }

    /**
     * @test
     *
     * @dataProvider sourceWithoutSecrets
     */
    #[Test]
    #[DataProvider('sourceWithoutSecrets')]
    public function it_leaves_source_without_secrets_alone(string $source, string $file = 'app/Service.php'): void
    {
        $lines = explode("\n", $source);

        $this->assertSame($this->numbered($lines), $this->uploadedLines($lines, $file));
    }

    /**
     * @return array<string, array{0: string, 1?: string}>
     */
    public static function sourceWithoutSecrets(): array
    {
        $blade = 'resources/views/a.blade.php';

        return [
            'comment naming a rule or a role' => ["// password: 'required'\n// login: 'admin1'"],
            'random token' => ['$token = Str::random(60);'],
            'hashed input' => ['$u->password = Hash::make($request->password);'],
            'config lookup' => ["\$secret = config('services.stripe.secret');"],
            'request input' => ["\$password = \$request->input('password');"],
            'boolean' => ['$pass = true;'],
            'throw expression' => ["\$apiKey = \$this->apiKey ?? throw new MissingKey('No key was given');"],
            'interpolated url' => ['$url = "https://{$user}:{$pass}@{$host}/x";'],
            'interpolated bearer' => ['$auth = "Bearer {$token}";'],
            'rule list' => ["'password' => ['required', 'confirmed'],"],
            'piped rules' => ["'password' => 'required|string|min:8',\n'token' => 'required|string|exists:invites,token',"],
            'cast' => ["'password' => 'hashed',"],
            'broker' => ["'passwords' => 'users',"],
            'column' => ["\$table->string('password');\n\$table->string('remember_token', 100)->nullable();"],
            'hidden attributes' => ["protected \$hidden = ['password', 'remember_token'];"],
            'password field' => ['<input type="password" name="password">', $blade],
            'csrf directive' => ["<form method=\"POST\">\n\t@csrf", $blade],
            'csrf field' => ['<input type="hidden" name="_token" value="{{ csrf_token() }}">', $blade],
            'route' => ["Route::post('/password/reset', [ResetController::class, 'store'])->name('password.update');"],
            'guard driver' => ["'guard' => ['api' => ['driver' => 'token']],"],
            'env lookup' => ["'secret' => env('STRIPE_SECRET'),"],
            'env boolean default' => ["'secret' => env('STRIPE_SECRET', null), 'key' => env('APP_KEY', ''),"],
            'class names' => ['use Illuminate\Auth\Passwords\PasswordBroker;'."\n".'$token = PersonalAccessToken::findToken($token);'],
            'comments' => ["// Reset the password before the token expires.\n# It's the user's secret: don't log it.\n/** @param  string  \$token  The plain text token */"],
            'docblock tail' => ["     * The password is hashed, don't compare it.\n     */\n    public function check(string \$password): bool"],
            'enum case' => ["case Password = 'password';\nconst API_TOKEN = 'api_token';"],
            'tabs' => ["\tif (\$a) {\n\t\treturn \$this->token;\t// tabbed\n\t}"],
            'numbers and hashes' => ["\$h = hash('sha256', \$token);\n\$c = 'utf8mb4_unicode_ci';\n\$n = 1234567890;"],
            'env file' => ["APP_NAME=Shop\nDB_PASSWORD=\nMAIL_PASSWORD=null\nREDIS_PASSWORD=\${DB_PASSWORD}", '.env.example'],
            'class with an escaped separator' => ["'auth.password' => 'Illuminate\\\\Auth\\\\Passwords\\\\PasswordResetServiceProvider',"],
            'cache key' => ["'key' => env('SESSION_CACHE_KEY', '_cache'),", 'config/cache.php'],
            'closure among the arguments' => ["\$credentials = array_filter(\$credentials, fn (\$key): bool => ! str_contains(\$key, 'password'));"],
            'country codes' => ["'PW' => 'Palau', 'en_PW' => 'en_001',"],
            'arm after a call' => ["self::hasToken() => 'has one',\n\$user->getPassword() => 'has another',"],
            'key elsewhere' => ["\$x = ['key' => 'email', 'name' => 'b'];"],
            'code in a distributed file' => ["'password' => env('DB_PASSWORD'),\n'token' => Str::random(60),", 'config.example'],
            'array shapes' => [" * @return array{user: string, token: non-empty-string}\n *     password: list<string>,\n *     token: int<1, max>,\n * @param array{share: ReportShare, token: App\\Models\\User} \$x"],
            'single rules' => ["'token' => ['exists:invites', 'required_with:email'], 'password' => 'same:confirmation',"],
            'expressions' => ["\$token = preg_replace('/[^a-z]+/', '', \$x);\n'password' => '/^(?=.*[a-z]).+\$/',"],
            'authentication drivers' => ["'auth' => 'sanctum',\n\$client->auth('web');"],
            'helpers' => ["\$password = str_replace('-', 'dash', \$x);\n\$credentials = Arr::only(\$config, ['name', 'email']);"],
            'lists of names' => ["\$request->only('token', 'email');\n\$table->renameColumn('password', 'passphrase_hash');"],
            'signature prefix' => ["if (hash_equals('sha256='.\$a, \$b)) {"],
            'script after an apostrophe' => ["<p>Don't share your key</p>\n<script>\nconst token = data.token;\nfetch('/x');\n</script>", $blade],
            'component after an apostrophe' => ["<p>You don't have a token</p>\n<Input token={project.token} password={form.password} />", 'resources/js/a.tsx'],
            'label after an apostrophe' => ["<p>We'll email you a link</p>\n<label>Password:</label> <span>It's required</span>", $blade],
            'script after a lone quote' => ["<p>The users' keys</p>\n<Input token={project.token} />\nconst token = data.token;\nfetch('/x');", $blade],
            'window starting inside a string' => ["    AND o.total > 0\n');\n\$token = \$value;\n\$name = 'bob';"],
            'options after a template' => ["const t = `a\${x}`;\nconst s = {base64:true};", 'resources/js/a.ts'],
            'window starting inside a template' => ["    SHOP_TOKEN: \\\${{ secrets.SHOP_TOKEN }}`,\n  secretInstructions: \"Go to settings\",\n  },\n  other: {", 'resources/js/a.ts'],
            'label in a heredoc' => ["\$html = <<<HTML\n  Password:\n  <b>Choose one</b>\nHTML;"],
            'commented out code' => ["/*\nconst token = data.token;\n<label>Password:</label> <span>x</span>", 'resources/js/a.js'],
            'comment holding a quote' => ["/*\n | The users' tokens\n */\n\$token = \$value;\n\$name = 'bob';"],
            'loop over keys' => ["foreach (\$request->all() as \$key => \$value) {\n    if (\$key === 'name') {"],
            'rules with expressions' => ["'password' => ['required', 'string', 'min:8', 'regex:/[a-z]/', 'regex:/[0-9]/'],\n'password' => 'required_without:provider|min:6',"],
            'names of secrets' => ["'canResetPassword' => Route::has('password.request'),\nonFinish: () => reset('password', 'password_confirmation'),\n\$user->createToken('mobile-token', ['orders:read']);"],
            'encrypted casts' => ["'credentials' => 'encrypted:array',\n'secret' => 'encrypted:collection',"],
            'formats' => ["sprintf('Authorization: Bearer %s', \$token);\nsprintf('%s/reset?token=%s', \$base, \$token);"],
            'csrf header' => ["'X-CSRF-TOKEN': document.querySelector('meta[name=\"csrf-token\"]').getAttribute('content')", 'resources/js/a.js'],
            'lookups' => ["\$token = DB::table('password_reset_tokens')->where('email', \$email)->first();\n\$password = Arr::get(\$data, 'password');\n\$token = data_get(\$payload, 'data.access_token');"],
            'configured keys' => ["'key' => 'spatie.permission.cache',\n'key' => 'id',\n'key' => 'dashboard',", 'config/permission.php'],
            'comments on secrets' => ["// The Authorization header takes no Bearer prefix.\n// Pass 'auto' to detect it."],
            'case named after a token' => ["case AccessToken = 'access';"],
            'fetch option' => ["fetch('/x', { credentials: 'same-origin' })", 'resources/js/a.js'],
            'path of a key' => ["'private_key' => storage_path('oauth-private.key'),"],
            'condition after a comparison' => ["if (\$token === \$x && Gate::allows('edit-posts')) {"],
            'algorithms' => ["'token' => 'sha256', 'password' => 'argon2id',"],
            'constants in capitals' => ['ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'],
            'list under a class name' => ["'App\\Secrets' => ['name', 'email'],"],
            'expression ending like a comment' => ["const a = \$x;\nconst token = data.token;\nconst parts = value.split(/\\s*,\\s*/);\nconst all = /a*/\nfoo('b');", 'resources/js/a.js'],
            'documented rules' => ["'password' => ['boolean', 'numeric', 'integer', 'file', 'url', 'date', 'in:a,b', 'not_in:c', 'starts_with:sk_', 'lowercase', 'mimes:pem,key', 'digits_between:4,8', 'date_format:Y-m-d', 'exclude_without:b', 'sometimes'],\n'token' => 'uuid', 'pin_code' => 'digits:4',"],
            'piped rules with an expression' => ["'password' => 'required|string|min:8|regex:/^(?=.*[a-z])(?=.*\\d).+\$/',"],
            'labels and messages' => ["'password' => 'Password', 'token' => 'API token',\nwithErrors(['password' => 'Wrong password']);\n'password' => ['The provided credentials are incorrect.'],"],
            'typed declarations' => ["let token: string | null = null;\nconst label: string = 'name';\n<label>Token: <input name=\"name\">", 'resources/js/a.ts'],
            'fields before an expression' => ["const routes = { login: handler2go };\nvalue.split(/\\s*,\\s*/);", 'resources/js/a.js'],
            'class beside an open string' => ["final class Sha256HmacV4Signer2\n{\n    private \$a = 'one"],
            'switch case' => ["case TOKEN:\n    return 'guest';"],
            'flags' => ["const isPassword = type === 'password' ? 'text' : 'password';\nshowPassword = !showPassword ? 'on' : 'off';", 'resources/js/a.js'],
            'chained members' => ["let token = document.head.querySelector('meta[name=\"csrf-token\"]');\nconst token = document.querySelector('meta')?.getAttribute('content');", 'resources/js/a.js'],
            'translations' => ["'password' => 'Contrase\u{f1}a',\n'token' => 'Das Passwort ist falsch.',", 'resources/lang/es/messages.php'],
            'abilities and resources' => ["\$user->can('manage-token', 'projects');\nRoute::resource('token', 'TokenController');\n\$token = uniqid('tok_', true);\n'password' => 'Must be at least 8 characters',"],
            'bound attribute' => ['<x-input-label for="password" :value="__(\'Password\')" /> <x-field password :value="$name" />', $blade],
            'echoes in a script' => ["apiKey: '{{ config('services.maps.key') }}',\nconst token = '{{ session('token') }}';\nmapboxgl.accessToken = '{{ config('services.mapbox.token') }}';\n<a href=\"/reset?token={{ \$token }}\" data-x=\"{!! \$y['token'] !!}\">", $blade],
            'echo cut short' => ["apiKey: '@{{ \$tok", $blade],
            'bound attribute with a call' => ['<x-a :token="$user->createToken(\'web\')" /> <x-b :token=\'$token\' />', $blade],
            'bound attribute of a component' => [":x=\"a\"\n<Map :token=\"user.createToken('web')\" :key=\"\$t('token')\" /> {{ \$t('token') }}", 'resources/js/a.vue'],
            'references in other formats' => ["\"password\": \"\${DB_PASSWORD}\",\n\"token\": \"\$TOKEN\",", 'a.json'],
            'identifiers with a known prefix' => ["const o = {base64: encode64, sk_test_key1: a}, p = {base64:encodeEverythingNow};\n\$sk_test_2 = \$x;", 'resources/js/a.js'],
            'variables in a url' => ['url: https://$USER:$TOKEN@acme.test', 'a.yml'],
            'simple variables in a url' => ['$url = "https://$user:$pass@acme.test/x";'],
            'container of an object' => ["const token={'type':'x', 'name': 'b'};", 'resources/js/a.js'],
            'text beside an echo' => ['<x-a b="Abc12345{{ $x }}">', $blade],
            'name made by an echo' => ["<div data-{{ \$name }}=\"x\">\n{!! \$k !!}=\"{!! \$v !!}\"\nwindow.{{ \$var }}={!! json_encode(\$x) !!};\n<x-a x-on:{{ \$event }}=\"open = true\">\n{{ \$a }}== 1", $blade],
            'attribute named by an echo after a field' => ["<input name=\"password\" {{ \$a }}=\"bar\">\n{!! \$k !!}=\"{!! \$v !!}\"\n@push('scripts')", $blade],
            'echo over several lines as a value' => ["<user-list :users=\"{{ json_encode([\n    'a' => 1,\n]) }}\"></user-list>\n<user-list :users='{!! json_encode([\n    'a' => 1,\n]) !!}'></user-list>\n<div x-data=\"{{ Js::from([\n    'open' => false,\n]) }}\" class=\"x\">\n<div x-data=\"{{\n    \$data\n}}\">\n<div x-init=\"a = {{ Js::from([\n    'b' => 1,\n]) }}\">\n<a onclick=\"location.href='{{ route('a', [\n    'b' => 1,\n]) }}'\">\nvar h = '<a href=\"{{ route(\n    'a'\n) }}\"';", $blade],
            'echo in a url' => ["<a href=\"https://bob:{{ \$x }}@acme.test/a\">\n<a href=\"https://{{ \$a }}:{{ foo(\n    'a'\n) }}@acme.test/a\">\n{{-- https://bob:{{ \$x }}@acme.test --}}", $blade],
            'directive after a label' => ["Password: {{ \$password }}\n\n@component('mail::button', ['url' => \$url])\nYour API token: {{ \$token }}\n@include('emails.footer')\nvar apiKey = {{ \$t }}\n@push('scripts')\nconst apiKey = ''\n  @push('scripts')", $blade],
            'name made by an echo in a component' => ["<div data-{{ name }}=\"x\">\n{{ a }}== 1 {{ b }}=== 2", 'resources/js/a.vue'],
            'text that looks like the start of a stand-in' => ["<p>^!!!!!!!~{{ \$x }} ^!!!!!!!!^ {{ \$y }}</p>\n     ^~~~~~~~~~~ {{ \$x }}", $blade],
            'long run before an echo' => ['<p>^!!!!!!!~{{ $x }} and {{ $y }}</p>', $blade],
            'caret before an echo' => ["<p>^~{{ \$x }} and {{ \$y }}</p>\na/b:^~{{ \$v }}\n<p>^!{!! \$x !!} and ^~!{{-- a --}}</p>", $blade],
            'control character in code' => ["\$a = it's + 'b\x08c';", 'resources/js/a.js'],
            'control characters beside an echo' => ["<p>\x08{{ \$x }}= \x06 {{ \$y }}</p>", $blade],
            'label before an attribute' => ["<label>Password:</label>\n<input {{ \$attributes }} type=\"text\" class=\"grid\">", $blade],
            'label before a directive' => ["<label>Password:</label>\n<input @disabled(\$x) class=\"grid\">\n<p>Password: <br/>\n<input @disabled(\$x) class=\"grid\">", $blade],
            'label before an echo' => ['<p>Password: {{ $hint }} <input @disabled($x) class="grid">', $blade],
            'label before a script' => ["<strong>API Token:</strong> {{ \$token }}\n<script>\nconst url = '/dashboard'", $blade],
            'text that looks like a stand-in' => ['<p>^!^ {{ $x }}</p>', $blade],
            'aligned fields' => ["  token:       buildToken\n  name:        buildName", 'resources/js/a.js'],
            'rule arguments' => ["'password' => 'same:newPassword', 'token' => 'size:40',\n'password' => 'different:old_password|max:64',"],
            'selectors' => ["    #password:focus { color: red; }\ninput#password:focus,\n#token:hover\n#api-key:disabled\nform #password:focus\n<p>&#8226; Token: expires</p>\n<p>&#8226; Token: expires</p>\n@push('scripts')", $blade],
            'selectors in a style sheet' => ["    #password:focus { color: red; }\n#token:hover", 'resources/css/a.css'],
            'selectors in a component' => ["  #password:focus { color: red; }\n#token:hover", 'resources/js/a.vue'],
            'selectors after a close tag' => ['<?php endif; ?> #password:focus { color: red; }', 'resources/views/a.php'],
            'unspaced assignments' => ["var token=response;\nvar token=null,password=value;\nlet apiKey=cfg,x=1;\nvar token=response.data;", $blade],
            'unspaced assignments in a script' => ["var token=response;\nvar token=null,password=value;\nlet apiKey=cfg,x=1;\nvar token=response.data;", 'resources/js/a.js'],
            'identifiers holding a digit' => ["cancelToken: defaultToConfig2,\nprivate token: OAuth2Token;\nsecret: Uint8Array;\nconst token = oauth2Value", 'resources/js/a.ts'],
            'types after a bar' => ["  | { token: AccessToken; id: number }\n        | ((\$tLo & 0x00ff0000) >> 8)", 'resources/js/a.ts'],
            'bits after a bar' => ["        | ((\$tLo & 0x00ff0000) >> 8)\n        | JSON_PRETTY_PRINT"],
            'literal types after a bar' => ["  | 'admin:read2go'\n  | login dashboard2", 'resources/js/a.ts'],
            'table in a view' => ['| Token: expires |', $blade],
            'ternary over several lines' => ["const token = a ?\n  first : 'x';\nconst b = c ? d\n  : token;", 'resources/js/a.js'],
            'statements without a semicolon' => ["const token = response.data\ntoast.success('Saved it')\nconst password = form.password\nnotify('dashboard')", 'resources/js/a.ts'],
            'selectors of a script' => ["const token = \$('meta[name=\"csrf-token\"]').attr('content');\nlet password = \$('#password').val();\nconst token = getCookie('XSRF-TOKEN');", 'resources/js/a.js'],
            'selectors of a script in a view' => ["const token = \$('meta[name=\"csrf-token\"]').attr('content');\nlet password = \$('#password').val();\nconst token = jQuery('#csrf-field').val();", $blade],
            'fields after a password' => ["return (\n  <InputLabel htmlFor=\"password\" value=\"Password\" />\n  <Input name=\"password\" type=\"password\" />\n  <Button value=\"Save it\" />\n  <Input name=\"password\"></Input><Button value=\"Save it\" />\n)", 'resources/js/a.tsx'],
            'key of failed attempts' => ["\$key = 'api:token:failed:'.\$ip;\n\$key = 'api:token:by-ip:'.\$ip;\nRateLimiter::hit('password:reset:'.\$email);"],
            'commit url' => ["/** @see https://github.com/acme/shop/blob/9f8e7d6c5b4a39281706f5e4d3c2b1a0deadbeef/src */\n// https://github.com/acme/shop/commit/9f8e7d6c5b4a39281706f5e4d3c2b1a0deadbeef"],
            'guard argument' => ["\$this->register('auth', 'dashboard');"],
            'text after a key' => ["-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\nabcdefgh\n\$a = 1;"],
            'code in attributes' => ["<button x-on:click=\"showPassword = !showPassword\">\n<button @click=\"showToken = !showToken\">\n<div x-data=\"{ password: @entangle('password'), secret: @entangle('form.code').live }\">\n<div x-data=\"{ password: \$wire.entangle('password') }\">\n<div x-data='{ password: \$wire.entangle(\"form.code\") }'>\n<div x-data=\"{ token: @js(\$token) }\">\n<input @input=\"password = \$event.target.value\">\n<button @click.prevent=\"password = \$el.value; token = \$refs.token.value\">", $blade],
            'code in attributes of a component' => ["<button @click=\"showToken = !showToken\">\n<input v-on:input=\"password = \$event.target.value\">", 'resources/js/a.vue'],
            'echoes inside code of an attribute' => [<<<'BLADE'
<div x-data="{ apiKey: '{{ config('services.maps.key') }}' }">
<x-a :b="{ token: '{{ session('token') }}' }">
<button @click="token = '{{ session('token') }}'">
<div x-data="{ password: '{!! old("password") !!}', b: 'c', token: {{ session('token') }} }">
<div x-data='{ apiKey: "{{ config('services.maps.key') }}" }'>
<div x-data="{{ config('services.maps.key') }}">
<div x-data="{ token: @js($t), b: '{{ old('b') }}', c: @entangle('password'), d: @json($d) }">
<div x-data="{ b: '@{{ token }}', {{-- a note --}} c: 'd' }">
<div x-data="{ apiKey: '{{ config(
    'services.maps.key'
) }}', b: 'c' }" title="d">
@push('scripts')
<div x-data="{
    apiKey: '{{ config('services.maps.key') }}',
    b: 'c',
}" title="d">
@push('scripts')
BLADE, $blade],
            'guards of a rule' => ["'current_password' => ['required', 'string', 'current_password:web'],\n'password' => 'current_password:web',\n['current_password:api'],\n'p' => 'required|current_password:web|min:8',"],
            'names given to a static call' => ["\$token = Socialite::driver('github')->user()->token;\n\$apiKey = ApiKey::where('status', 'active');\n'api_key' => [Rule::unique('users', 'api_key')],\n'api_key' => Rule::exists('keys', 'name'),"],
            'icon' => ['<path d="M12 15.75h.007v.008H12v-.008Z" />', $blade],
            'measurement id' => ["gtag('config', 'G-1A2B3C4D5E')", $blade],
            'expressions of a script' => ["x.replace(/[\"']/g, '-')\nx.match(/name=\"([^\"]+)\"/)[1]; foo('bar')\nconst token = x.match(/<meta name=\"csrf-token\" content=\"(.*?)\"/)", 'resources/js/a.js'],
            'comparisons of other values' => ["if ((\$_GET['tab'] ?? '') === 'users') {\nreturn (\$token) => 'a message';\nif (count(\$request->all()) === 1 && trim(\$name) === 'bob') {"],
            'rows of other settings' => ["[['name' => 'api_token', 'type' => 'text'], ['name' => 'title', 'value' => 'Shop']],"],
            'attribute' => ["#[Route('/token', name: 'token')]\npublic function show(string \$token): string\n\$name = 'bob';"],
            'statement in an interpolation' => ["\$x = \"{\$f(function () { return 1; })} b\";\n\$name = 'bob';"],
            'uncommon literals' => ["\$f = sprintf('%08x', \$token);\n\$c = 'color:#1299DA';\n\$cron = '*/5 * * * *';\n\$r = '/^[A-Z0-9]{8,}\$/';"],
            'class names with digits' => ['$client = new SesV2Client; // see createArgon2idDriver() and getSchemeAndHttpHost()'],
            'svg path' => ['<path d="M0 0h24v24H0z M12.5 3v4h2l-3 5"/>', $blade],
            'migration name' => ["'2024_01_15_103000_create_password_reset_tokens_table'"],
            'empty lines' => ["\n\n\$a = 1;\n"],
        ];
    }

    /**
     * @test
     *
     * @dataProvider templateNames
     */
    #[Test]
    #[DataProvider('templateNames')]
    public function it_keeps_what_stands_beside_an_echo(string $file): void
    {
        $characters = array_map('chr', range(32, 126));
        $marks = array_filter($characters, 'ctype_punct');
        $neighbours = $characters;

        foreach ($marks as $mark) {
            array_push($neighbours, ...array_map(static fn (string $next): string => $mark.$next, $marks));
        }

        $redactor = new SourceRedactor;
        $changed = [];

        foreach (['<p>%s</p>', '<p title="%s">', "<p title='%s'>", '<a x-data="{ a: \'%s\', b: 1 }">', '<a :x="a + %s + c">'] as $place) {
            foreach (['{{ $x }}', '{!! $x !!}', '{{-- x --}}'] as $echo) {
                foreach ($neighbours as $neighbour) {
                    foreach ([$neighbour.$echo, $echo.$neighbour] as $text) {
                        $line = sprintf($place, $text).' {{ $y }}';
                        $redacted = $redactor->redact([$line], $file)[0];
                        $changed += $redacted === $line ? [] : [$line => $redacted];
                    }
                }
            }
        }

        $this->assertSame([], $changed);
    }

    /**
     * @test
     *
     * @dataProvider echoes
     */
    #[Test]
    #[DataProvider('echoes')]
    public function it_keeps_the_lines_around_an_echo(string $open, string $close): void
    {
        // What is called in the echo, with the line ends after its start, in its middle and before its end.
        $places = ["foo('a', %s)", "\nfoo('a', %s)", "\n\n\nfoo('a', %s)", "foo(\n'a', %s)", "foo(\n'a',\n%s,\n'b')", "foo('a', %s)\n", "foo('a', %s)\n\n\n"];
        // Q is the quote of the holder and q the other one.
        $holders = ['<p>%s', '<b title=Q%sQ', '<b :a=Q%sQ', '<b @a=Q%sQ', '<b x-data=Q%sQ', '<b x-data=Q{ a: q%sq, b: 1 }Q', '<b x-init=Qa = %sQ',
            'var h = Q%sQ', '<b title=Qf(q%sq)Q', '<b @a=Qf(q%sq)Q', 'var h = Q<a href=q%sqQ', '<b title=Qhttps://u:%s@acme.testQ'];
        $redactor = new SourceRedactor;
        $failed = [];

        foreach ($holders as $holder) {
            foreach (['"\'', '\'"'] as $quotes) {
                foreach ($places as $place) {
                    foreach (['%s', '%s/%s'] as $number) {
                        foreach (['', ' class="c"', '>', ">\n<i>"] as $end) {
                            foreach (['', 'before', 'inside', 'after'] as $planted) {
                                $echo = $open.' '.sprintf($place, $planted === 'inside' ? "['password' => 'opensesame']" : '1').' '.$close;
                                $source = sprintf(strtr($holder, 'Qq', $quotes), str_replace('%s', $echo, $number)).$end;
                                $source = ($planted === 'before' ? '<x-a data-token="opensesame"> ' : '').$source.($planted === 'after' ? "\n<x-a data-token=\"opensesame\">" : '');
                                $lines = explode("\n", $source);
                                $redacted = implode("\n", $redactor->redact($lines, 'resources/views/a.blade.php'));

                                if ($planted === '' ? $redacted !== $source : $redacted !== str_replace('opensesame', '***', $source)) {
                                    $failed[$source] = $redacted;
                                }
                            }
                        }
                    }
                }
            }
        }

        $this->assertSame([], array_slice($failed, 0, 5), count($failed).' windows');
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function echoes(): array
    {
        return ['escaped' => ['{{', '}}'], 'raw' => ['{!!', '!!}'], 'comment' => ['{{--', '--}}'], 'of a script' => ['@{{', '}}']];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function templateNames(): array
    {
        return ['view' => ['resources/views/a.blade.php'], 'component' => ['resources/js/a.vue']];
    }

    /**
     * @test
     *
     * @dataProvider textHoldingSecrets
     */
    #[Test]
    #[DataProvider('textHoldingSecrets')]
    public function it_hides_secrets_in_every_free_text_field(string $text, string $secret, string $expected): void
    {
        $issue = new Issue(
            message: $text,
            location: new Location('app/A.php', 3),
            severity: Severity::High,
            recommendation: $text,
            metadata: ['note' => $text, 'nested' => ['deep' => [$text, 7, true, null]]],
        );
        $result = AnalysisResult::failed('demo', $text, [$issue], 0.5, ['detail' => $text]);
        $record = new SuppressionRecord($issue, SuppressionType::Config, $text);

        config(['app.url' => $text, 'shieldci.ignore_errors' => ['demo' => [['message' => $text]]]]);

        $report = $this->report([$result], ['demo' => [$record]], [new ParseFailure('app/B.php', 2, $text, ParseFailureCause::SyntaxError)]);
        $payload = $this->payload($report);
        $uploadedIssue = [
            'message' => $expected,
            'location' => ['file' => 'app/A.php', 'line' => 3],
            'severity' => 'high',
            'recommendation' => $expected,
            'metadata' => ['note' => $expected, 'nested' => ['deep' => [$expected, 7, true, null]]],
        ];

        $this->assertStringNotContainsString($secret, (string) json_encode($payload, JSON_UNESCAPED_SLASHES));
        $this->assertSame([
            [
                'analyzer_id' => 'demo',
                'status' => 'failed',
                'message' => $expected,
                'issues' => [$uploadedIssue],
                'execution_time' => 0.5,
                'metadata' => ['detail' => $expected],
                'suppressed_issues' => [$uploadedIssue + ['suppression' => ['type' => 'config', 'description' => $expected]]],
            ],
        ], $payload['results']);
        $this->assertSame($expected, data_get($payload, 'metadata.app_url'));
        $this->assertSame($expected, data_get($payload, 'configuration.ignore_errors.demo.0.message'));
        $this->assertSame($expected, data_get($payload, 'parse_failures.0.message'));
        $this->assertSame('app/B.php', data_get($payload, 'parse_failures.0.path'));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function textHoldingSecrets(): array
    {
        return [
            'url userinfo' => ['Hardcoded URL: "https://deploy:Hunter2Pass@staging.acme.test/hook"', 'Hunter2Pass', 'Hardcoded URL: "https://***:***@staging.acme.test/hook"'],
            'query token' => ['Calls https://acme.test/cb?token=tok9f8e7d6c5b4a&x=1', 'tok9f8e7d6c5b4a', 'Calls https://acme.test/cb?token=***&x=1'],
            'quoted random value' => ["between 'tok9f8e7d6c5b4a' and 'other'", 'tok9f8e7d6c5b4a', "between '***' and 'other'"],
            'quoted password' => ['Hardcoded password "hunter2" found', 'hunter2', 'Hardcoded password "***" found'],
            'several lines' => ["first\n\tDB_PASSWORD=hunter2\r\nlast", 'hunter2', "first\n\tDB_PASSWORD=***\r\nlast"],
            'quoted path before a value' => ['Found "vault/db-password": "opensesame" here', 'opensesame', 'Found "vault/db-password": "***" here'],
            'password after a rule' => ["Rule 'current_password:hunter2abc9' fails", 'hunter2abc9', "Rule 'current_password:***' fails"],
            'id in lower case' => ["Found 'g-1a2b3c4d5e' here", 'g-1a2b3c4d5e', "Found '***' here"],
            'random key' => ["Found 'Kw8x2pQ9Zt4mN7rB1cV6' here", 'Kw8x2pQ9Zt4mN7rB1cV6', "Found '***' here"],
            'coloured text' => ["\x1B[31mpassword=opensesame9\x1B[0m and password=sunshine99", 'opensesame9', 'password=*** and password=***'],
            'licence key' => ['Found A1B2C-3D4E5-F6G7H-8J9K0 here', 'A1B2C-3D4E5', 'Found *** here'],
            'url without a user' => ['Connects to redis://:opensesame@cache:6379', 'opensesame', 'Connects to redis://***:***@cache:6379'],
            'key cut short' => ['new StripeClient(sk_test_4eC39HqLy', '4eC39HqLy', 'new StripeClient(sk_test_***'],
            'value on the line after its key' => ["password:\nhunter2go", 'hunter2go', "password:\n***"],
            'padded token after a path' => ['Found v2/kJ83hdQ0zLm29XvbT5Rw== here', 'kJ83hdQ0zLm29XvbT5Rw', 'Found *** here'],
            'path of generated tokens' => ['Found aB3dE5fG7hJ9kL2mQ/xY8zW6vU4tS2rQ0pZ here', 'xY8zW6vU4tS2rQ0pZ', 'Found *** here'],
            'colour between two values' => ["password=hunter2go is \x1B[1mbold\x1B[0m and token=sunshine9 too", 'sunshine9', 'password=*** is bold and token=*** too'],
        ];
    }

    /**
     * @test
     *
     * @dataProvider textWithoutSecrets
     */
    #[Test]
    #[DataProvider('textWithoutSecrets')]
    public function it_leaves_text_without_secrets_alone(string $text): void
    {
        $issue = new Issue($text, new Location('app/A.php', 3), Severity::Low, $text, ['note' => $text]);
        $report = $this->report([AnalysisResult::failed('demo', $text, [$issue])]);

        $this->assertSame($report->toArray(), $this->payload($report));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function textWithoutSecrets(): array
    {
        return [
            'algorithm after a secret word' => ['The password is sha256 here'],
            'whitespace' => ["One\n\ttwo  three\r\nfour "],
            'colour codes' => ["\e[31mNot found\e[0m"],
            'code references' => ['Use $token = Str::random(60) or $user->password = Hash::make($request->password) instead.'],
            'config references' => ["Set 'password' => env('DB_PASSWORD') in config/database.php"],
            'lookup' => ["Replace env('API_TOKEN') with config('services.api.token')"],
            'advisory' => ['GHSA-jfh8-c2jp-5v3q affects acme/pkg (CVE-2024-12345, PKSA-1b2c-3d4e-5f6g)'],
            'prose' => ['The password field is missing. Token: expired. A secret must be set.'],
            'array shape' => ["Offset 'emai' does not exist on array{email: string, password: string}."],
            'nested array shape' => ['Returns array{a: array{b: int}, token: non-empty-string, password: list<string>, secret: App\Models\User, api_key: ReportShare, pwd: int<1, max>}'],
            'bearer scheme' => ['Uses bearer authentication without HTTPS'],
            'open-ended names' => ["Appends to '?token=', then to 'api_key='. Both are logged"],
            'advice after a name' => ['exposes password, api_token: add them to $hidden'],
            'an empty assignment' => ['a line that starts with APP_KEY= followed by the value'],
            'class with digits' => ['Class App\Services\Sha256HmacV4Signer2 is too long'],
            'linked advisory' => ['See https://github.com/advisories/GHSA-v2v4-37r5-5v8g or sha512-2kkt7niJ6MgEPxF0bYdQ6etZaAfQvDcLKckhy1yIQ'],
            'quoted method before prose' => ["In 'App\\A::resetPassword': stores it as it is, and \"acme/jwt-auth\": unmaintained package"],
            'request value' => ["N+1 query: executing '\$user->api_key = \$request->input('token')' inside loop"],
            'names with numbers' => ["Public method 'convertIPv4ToIPv6' has no PHPDoc comment. See convertIso8601ToRfc3339, Http2Tls13Client, Iso3166Alpha3CountryCode and Mt940ToCamt053Converter"],
            'names of conversions' => ["Class 'Mp3ToM4aConverter' has 12 business methods, like bin2base64, utf8ToBase64, Base64UrlToS3V4Signer and P2pB2bB2cReport"],
            'guard of a rule' => ["Route uses 'current_password:web' rule."],
            'constant types' => ["returns array{id: int, password: array{'required', 'string'}}."],
            'never type' => ['returns array{token: *NEVER*}.'],
            'grouped words' => ['Reads abcd-1234-efgh-5678, A1B2-C3D45, x1-y2-z3-w4-a5-b6-c7-d8 and php82-laravel11-mysql80-redis7'],
            'package named after a secret' => ['Replace with "php-open-source-saver/jwt-auth": composer require php-open-source-saver/jwt-auth'],
            'method named after a secret' => ["Manual service resolution in 'App\\Http\\Controllers\\AuthController::resetPassword': new PasswordResetService()"],
            'variables' => ['Pass $apiKey = $this->apiKey, or "password" => $password, to it'],
            'interpolated user info' => ['Builds "https://{$user}:{$pass}@{$host}/x"'],
            'quoted code' => ["Avoid 'token' => \$token and password = env('X') or the mysql connection"],
            'component property' => ['Pass <Input token={project.token} /> instead'],
            'private addresses' => ['Connects to 10.0.0.5:6379, 192.168.1.10 and 172.16.0.2 over plain HTTP'],
            'integrity hash' => ['"integrity": "sha512-2kkt/7niJ6MgEPxF0bYdQ6etZaA+fQvDcLKckhy1yIQOzaoKjBBjSj63/aLVjYE3qhRt5dvM+uUyfCg6UKCBbA=="'],
            'words after a password' => ['Login failed, password=***. Verify settings in config/database.php for the "mysql" connection'],
            'host name' => ['Calls https://acme-shop-git-fix-k2j3h4l5m6-acme.vercel.app/api'],
            'absolute path' => ['Failed to open /var/www/releases/4f3ab1f7e0c3a9b4/public/.env'],
            'asset names' => ['public/build/assets/app-4ed993c7a1b2c3d4.js is not minified'],
            'private address' => ['Trusts the proxy at 10.0.0.1'],
            'invalid utf-8' => ["caf\xE9 is closed"],
        ];
    }

    /**
     * Fills every text the analyzers can build with names that only sound like a secret.
     *
     * @test
     *
     * @dataProvider namesSoundingLikeSecrets
     */
    #[Test]
    #[DataProvider('namesSoundingLikeSecrets')]
    public function it_leaves_the_texts_of_the_analyzers_alone(string $name): void
    {
        $finder = new NodeFinder;
        $redactor = new SourceRedactor;
        $texts = $altered = [];

        foreach (Finder::create()->files()->in(dirname(__DIR__, 3).'/src/Analyzers')->name('*.php') as $file) {
            $nodes = (new ParserFactory)->createForNewestSupportedVersion()->parse($file->getContents()) ?? [];

            foreach ($finder->findInstanceOf($nodes, Expr::class) as $expression) {
                $text = $this->render($expression, $name);

                // An ini setting with such a name does hold a secret, and the analyzer reads none.
                if (substr_count($text, ' ') > 1 && ! str_starts_with($text, "Set {$name} = ")) {
                    $texts[$text] = true;
                }
            }
        }

        foreach (array_keys($texts) as $text) {
            if ($redactor->redactExcerpt($text) !== $text) {
                $altered[$text] = $redactor->redactExcerpt($text);
            }
        }

        $this->assertGreaterThan(500, count($texts));
        $this->assertSame([], $altered);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function namesSoundingLikeSecrets(): array
    {
        $names = ['ApiKey', 'App\Http\Controllers\AuthController::resetPassword', 'createToken', 'withSecret', 'acme/jwt-auth', 'password.reset', 'services.stripe.secret', 'app/Http/PasswordController.php', 'password_reset_tokens', 'DB_PASSWORD', '$apiKey'];

        return array_combine($names, array_map(static fn (string $name): array => [$name], $names));
    }

    /** The text of an expression, with the name for each part that is not known. */
    private function render(Node $node, string $name): string
    {
        return match (true) {
            $node instanceof String_, $node instanceof InterpolatedStringPart => $node->value,
            $node instanceof Concat => $this->render($node->left, $name).$this->render($node->right, $name),
            $node instanceof InterpolatedString => implode('', array_map(fn (Node $part): string => $this->render($part, $name), $node->parts)),
            $node instanceof FuncCall && $node->name instanceof Name && $node->name->toString() === 'sprintf' && $node->args[0] instanceof Arg => (string) preg_replace_callback(
                '/%(?:\d\$)?[\d.]*([sdf%])/',
                static fn (array $match): string => ['s' => $name, 'd' => '7', 'f' => '0.5', '%' => '%'][$match[1]],
                $this->render($node->args[0]->value, $name)
            ),
            // The call that service-container-resolution quotes after the name of a method.
            $node instanceof ArrayDimFetch && $node->dim instanceof String_ && $node->dim->value === 'pattern' => 'new PasswordResetService()',
            default => $name,
        };
    }

    /** @test */
    #[Test]
    public function it_hides_a_value_found_in_the_snippet_wherever_the_issue_repeats_it(): void
    {
        $issue = new Issue(
            message: 'Literal hunter2go is compared here',
            location: new Location('app/A.php', 1),
            severity: Severity::High,
            recommendation: 'Remove hunter2go',
            metadata: ['value' => 'hunter2go'],
            codeSnippet: new CodeSnippet(base_path('app/A.php'), 1, [1 => "\$password = 'hunter2go';"]),
        );

        $json = (string) json_encode($this->payload($this->report([AnalysisResult::failed('demo', 'Failed', [$issue])])));

        $this->assertStringNotContainsString('hunter2go', $json);
        $this->assertStringContainsString('Literal *** is compared here', $json);
    }

    /**
     * @test
     *
     * @dataProvider messagesNamingOrdinaryValues
     */
    #[Test]
    #[DataProvider('messagesNamingOrdinaryValues')]
    public function it_keeps_a_message_whose_snippet_holds_an_ordinary_word(string $line, string $message): void
    {
        $payload = $this->payload($this->snippetReport([$line], 'app/A.php', $message));

        $this->assertSame($message, data_get($payload, 'results.0.issues.0.message'));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function messagesNamingOrdinaryValues(): array
    {
        return [
            'signature prefix' => ["hash_equals('sha256='.\$a, \$b);", "Compares 'sha256='.hash with hash_equals"],
            'identifier' => ["const API_TOKEN = 'step2_token';", 'See step2_token in step2_token.php'],
            'part of a word' => ["\$password = 'hunter2';", 'Rename the hunter2000 class'],
        ];
    }

    /** @test */
    #[Test]
    public function it_hides_a_quoted_value_made_of_several_words(): void
    {
        $payload = $this->payload($this->snippetReport(["\$password = 'acme-prod-2024';"], 'app/A.php', "Found 'acme-prod-2024' in acme-prod-2024.php"));

        $this->assertSame("Found '***' in acme-prod-2024.php", data_get($payload, 'results.0.issues.0.message'));
    }

    /** @test */
    #[Test]
    public function it_reads_a_message_apart_from_the_language_of_the_snippet(): void
    {
        $payload = $this->payload($this->snippetReport(["'a' => 'b',"], 'lang/en/auth.php', "Compares 'opensesame' === \$token"));

        $this->assertSame("Compares '***' === \$token", data_get($payload, 'results.0.issues.0.message'));
    }

    /** @test */
    #[Test]
    public function it_hides_a_value_only_in_the_issue_it_was_found_in(): void
    {
        $issue = static fn (string $line): Issue => new Issue('See release2go', new Location('app/A.php', 1), Severity::High, 'Fix', [], new CodeSnippet('app/A.php', 1, [1 => $line]));
        $payload = $this->payload($this->report([AnalysisResult::failed('demo', 'Failed', [$issue("\$password = 'release2go';"), $issue('$a = 1;')])]));

        $this->assertSame('See ***', data_get($payload, 'results.0.issues.0.message'));
        $this->assertSame('See release2go', data_get($payload, 'results.0.issues.1.message'));
    }

    /** @test */
    #[Test]
    public function it_survives_metadata_that_cannot_be_encoded(): void
    {
        $throwing = new class implements JsonSerializable
        {
            public function jsonSerialize(): mixed
            {
                throw new LogicException('password: hunter2');
            }
        };
        $recursive = ['password' => 'hunter', 'name' => 'shop'];
        $recursive['self'] = &$recursive;
        $recursive['again'] = &$recursive;
        $deep = 'hunter2';

        for ($level = 0; $level < 600; $level++) {
            $deep = [$deep];
        }

        $metadata = ['object' => $throwing, 'loop' => $recursive, 'deep' => $deep, 'last' => 'kept'];
        $payload = $this->payload($this->report([AnalysisResult::passed('demo', 'Passed', 0.0, $metadata)]));
        $json = json_encode($payload);

        $this->assertIsString($json);
        $this->assertStringNotContainsString('hunter', $json);
        $this->assertSame('kept', data_get($payload, 'results.0.metadata.last'));
        $this->assertSame('shop', data_get($payload, 'results.0.metadata.loop.name'));
        $this->assertSame('hunter', $recursive['password']);
    }

    /** @test */
    #[Test]
    public function it_hides_a_value_under_a_secret_metadata_key(): void
    {
        $metadata = ['password' => 'hunter', 'credentials' => (object) ['token' => 'sunshine', 'count' => 2], 'severity' => Severity::High];
        $payload = $this->payload($this->report([AnalysisResult::passed('demo', 'Passed', 0.0, $metadata)]));

        $this->assertSame(
            '{"password":"***","credentials":{"token":"***","count":2},"severity":"high"}',
            json_encode(data_get($payload, 'results.0.metadata'))
        );
    }

    /** @test */
    #[Test]
    public function it_keeps_identifiers_in_the_report_metadata(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('demo', 'Passed'));
        config(['app.url' => 'https://acme-shop-git-fix-k2j3h4-acme.vercel.app']);
        $git = ['commit' => '9f8e7d6c5b4a39281706f5e4d3c2b1a0deadbeef', 'branch' => 'bot/fix-login-011CUxQk9Zb3mT7Vn2', 'base_branch' => 'release/011CUxQk9Zb3mT7Vn2', 'repository' => 'acme/shop', 'pr_number' => '12'];
        $report = (new Reporter)->generate($results, gitContext: $git);

        $this->assertSame($report->metadata, $this->payload($report)['metadata']);
    }

    /**
     * @test
     *
     * @dataProvider snippetPaths
     */
    #[Test]
    #[DataProvider('snippetPaths')]
    public function it_uploads_the_snippet_path_relative_to_the_base_path(string $path, string $expected): void
    {
        $path = str_replace('{base}', base_path(), $path);
        $issue = new Issue('M', null, Severity::Low, 'R', [], new CodeSnippet($path, 4, [4 => '$a = 1;'], 2));
        $report = $this->report([AnalysisResult::failed('demo', 'Failed', [$issue])]);

        $this->assertSame(
            ['file' => $expected, 'target_line' => 4, 'lines' => [4 => '$a = 1;'], 'context_lines' => 2],
            data_get($this->payload($report), 'results.0.issues.0.code_snippet')
        );
        $this->assertSame($path, data_get($report->toArray(), 'results.0.issues.0.code_snippet.file'));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function snippetPaths(): array
    {
        return [
            'under the base path' => ['{base}/app/Models/User.php', 'app/Models/User.php'],
            'outside the base path' => ['/home/deploy/other/User.php', 'User.php'],
            'escaping the base path' => ['{base}/../other/User.php', 'User.php'],
            'windows path' => ['C:\\Users\\bob\\User.php', 'User.php'],
            'already relative' => ['app/Models/User.php', 'app/Models/User.php'],
        ];
    }

    /** @test */
    #[Test]
    public function it_changes_the_upload_only(): void
    {
        config(['shieldci.report.show_code_snippets' => true]);

        $line = "    'password' => 'hunter2secret',";
        $issue = new Issue("Found 'tok9f8e7d6c5b4a'", new Location('app/A.php', 1), Severity::High, 'Fix', ['password' => 'hunter'], new CodeSnippet(base_path('app/A.php'), 1, [1 => $line]));
        $report = $this->report([AnalysisResult::failed('demo', 'Failed', [$issue])], ['demo' => [new SuppressionRecord($issue, SuppressionType::Inline, 'x')]]);
        $reporter = (new Reporter);
        $reporter->setDecorated(false);

        $before = [$report->toArray(), $reporter->toJson($report), $reporter->toConsole($report)];
        $uploaded = (string) json_encode($reporter->toApi($report));

        $this->assertSame($before, [$report->toArray(), $reporter->toJson($report), $reporter->toConsole($report)]);
        $this->assertStringContainsString($line, $before[1]);
        $this->assertStringContainsString($line, $before[2]);
        $this->assertStringNotContainsString('hunter', $uploaded);
        $this->assertStringNotContainsString('tok9f8e7d6c5b4a', $uploaded);
    }

    /** @test */
    #[Test]
    public function it_redacts_the_snippet_of_a_real_analyzer(): void
    {
        $source = <<<'PHP'
<?php

return [
    'debug' => true,
    'key' => 'base64:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=',
    'password' => env('DB_PASSWORD', 'realdefault'),
];
PHP;
        $directory = $this->applicationHolding($source);
        $analyzer = app(DebugModeAnalyzer::class);
        $analyzer->setBasePath($directory);
        $analyzer->setPaths(['config']);
        $result = $analyzer->analyze();

        $report = (new Reporter)->generate($this->resultsOf($result));
        $plain = (string) json_encode($report->toArray(), JSON_UNESCAPED_SLASHES);
        $uploaded = (string) json_encode($this->payload($report), JSON_UNESCAPED_SLASHES);

        foreach (['c2VjcmV0c2Vj', 'realdefault', $directory] as $private) {
            $this->assertStringContainsString($private, $plain);
            $this->assertStringNotContainsString($private, (string) json_encode(data_get($this->payload($report), 'results.0.issues.0.code_snippet'), JSON_UNESCAPED_SLASHES));
        }

        $this->assertStringContainsString("'debug' => true,", $uploaded);
        $this->assertStringContainsString("env('DB_PASSWORD', '", $uploaded);
    }

    /** @test */
    #[Test]
    public function it_sends_no_secret_with_the_report_command(): void
    {
        app()->setBasePath($this->applicationHolding(<<<'PHP'
<?php

return [
    'debug' => true,
    'password' => env('DB_PASSWORD', 'realdefault'),
    'webhook' => 'https://deploy:Hunter2Pass@staging.acme.test/hook',
];
PHP));
        config([
            'app.url' => 'https://admin:Hunter2Pass@acme.test',
            'shieldci.ci_mode_analyzers' => ['debug-mode'],
            'shieldci.fail_on' => 'never',
            'shieldci.paths.analyze' => ['config'],
        ]);
        Http::fake(['api.test.shieldci.com/api/reports' => Http::response(['success' => true])]);

        Artisan::call('shield:analyze', ['--report' => true, '--ci' => true]);

        $bodies = Http::recorded()->map(static fn (array $pair): string => $pair[0]->body());
        $this->assertCount(1, $bodies);
        $body = (string) $bodies->first();

        $this->assertStringContainsString('DB_PASSWORD', $body);
        $this->assertStringContainsString('staging.acme.test', $body);
        $this->assertStringNotContainsString('realdefault', $body);
        $this->assertStringNotContainsString('Hunter2Pass', $body);
    }

    /**
     * @test
     *
     * @dataProvider withheldFiles
     */
    #[Test]
    #[DataProvider('withheldFiles')]
    public function it_withholds_text_it_cannot_redact(string $file): void
    {
        $report = $this->snippetReport(["\$password = 'hunter';", '$a = 1;'], $file, "Set password: hunter2\nthen retry");
        $limit = (string) ini_get('pcre.backtrack_limit');
        $jit = (string) ini_get('pcre.jit');
        ini_set('pcre.jit', '0');
        ini_set('pcre.backtrack_limit', '0');

        try {
            $payload = $this->payload($report);
        } finally {
            ini_set('pcre.backtrack_limit', $limit);
            ini_set('pcre.jit', $jit);
        }

        $this->assertStringNotContainsString('hunter', (string) json_encode($payload));
        $this->assertSame([11, 12], array_keys((array) data_get($payload, 'results.0.issues.0.code_snippet.lines')));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function withheldFiles(): array
    {
        return ['source' => ['app/A.php'], 'config' => ['config/app.php'], 'environment' => ['.env']];
    }

    /**
     * @test
     *
     * @dataProvider adversarialText
     */
    #[Test]
    #[DataProvider('adversarialText')]
    public function it_stays_linear_on_adversarial_input(string $unit, string $file): void
    {
        $jit = (string) ini_get('pcre.jit');
        ini_set('pcre.jit', '0');

        try {
            // The same amount of text both ways: the short input redacted eight times, and an
            // input eight times as long redacted once. Linear work costs about the same both ways,
            // quadratic work about 8 times as much for the long input. Timing equal work keeps
            // both measurements long enough that CPU-time accounting does not skew the ratio.
            // Contention only ever adds to a measurement, so the lowest of each is compared, and
            // a slow machine is given more attempts rather than a verdict.
            $short = $long = INF;

            for ($attempt = 0; $attempt < 10; $attempt++) {
                $short = min($short, $this->redactionCost($unit, 2_500, $file, 8));
                $long = min($long, $this->redactionCost($unit, 20_000, $file, 1));

                if ($long < 3 * max($short, 0.01)) {
                    break;
                }
            }
        } finally {
            ini_set('pcre.jit', $jit);
        }

        $this->assertLessThan(3, $long / max($short, 0.01));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function adversarialText(): array
    {
        $units = [
            'letters' => 'a',
            'mixed runs' => 'a1B',
            'quotes' => "'",
            'keys' => 'password=',
            'key words' => 'password ',
            'schemes' => 'a://b:',
            'close tags' => '?>a ',
            'echoes' => '{{ ',
            'open comments' => '{{--',
            'lookups' => '$(',
            'bound attributes' => ':a="[',
            'bound attributes over lines' => ' :a="[',
            'whole echoes' => '{{ a }}=',
            'echoes in attributes' => ':a="{{ b }}" ',
            'carets' => '^!',
            'tags' => '<a ',
            'expressions' => '=/a',
            'assignments' => "\$p='",
            'lone quotes' => "' token = x ",
            'brackets' => '([',
            'closing brackets' => ')',
            'fields' => ' value="x"',
            'words' => 'admin:',
            'comments' => '/*',
            'separators' => 'a-',
            'spaces' => ' ',
            'calls' => "f('password',",
            'secret values' => "'password'=>'hunter2x',",
        ];
        $cases = [];

        foreach ($units as $name => $unit) {
            $cases[$name] = [$unit, 'resources/js/a.js'];
            $cases[$name.' in a view'] = [$unit, 'resources/views/a.blade.php'];
        }

        return $cases;
    }

    private function applicationHolding(string $config): string
    {
        $directory = $this->makeTempDirectory();
        mkdir($directory.'/config');
        file_put_contents($directory.'/config/app.php', $config);

        return $directory;
    }

    private function redactionCost(string $unit, int $length, string $file, int $times): float
    {
        $text = substr(str_repeat($unit, intdiv($length, strlen($unit)) + 1), 0, $length);
        $cost = 0.0;

        for ($run = 0; $run < $times; $run++) {
            $report = $this->snippetReport([...str_split($text, 250), $text], $file, $text);
            $start = $this->cpuTime();
            $this->payload($report);
            $cost += $this->cpuTime() - $start;
        }

        return $cost;
    }

    private function cpuTime(): float
    {
        $usage = (array) getrusage();
        $seconds = $usage['ru_utime.tv_sec'] ?? 0;
        $micro = $usage['ru_utime.tv_usec'] ?? 0;

        return (is_int($seconds) ? $seconds : 0) + (is_int($micro) ? $micro : 0) / 1e6;
    }

    /**
     * @param  list<string>  $lines
     * @return array<int, string>
     */
    private function numbered(array $lines): array
    {
        return array_combine(range(11, 10 + count($lines)), $lines);
    }

    /**
     * @param  list<string>  $lines
     * @return array<int, string>
     */
    private function uploadedLines(array $lines, string $file): array
    {
        $uploaded = data_get($this->payload($this->snippetReport($lines, $file, 'Message')), 'results.0.issues.0.code_snippet.lines');
        $this->assertIsArray($uploaded);
        $text = [];

        foreach ($uploaded as $number => $line) {
            $this->assertIsInt($number);
            $this->assertIsString($line);
            $text[$number] = $line;
        }

        return $text;
    }

    /**
     * @param  list<string>  $lines
     */
    private function snippetReport(array $lines, string $file, string $message): AnalysisReport
    {
        $snippet = new CodeSnippet(base_path($file), 11, $this->numbered($lines));

        return $this->report([AnalysisResult::failed('demo', 'Failed', [
            new Issue($message, new Location($file, 11), Severity::High, 'Fix it', [], $snippet),
        ])]);
    }

    /**
     * @param  list<ResultInterface>  $results
     * @param  array<string, list<SuppressionRecord>>  $suppressed
     * @param  list<ParseFailure>  $parseFailures
     */
    private function report(array $results, array $suppressed = [], array $parseFailures = []): AnalysisReport
    {
        $generated = (new Reporter)->generate($this->resultsOf(...$results));

        return new AnalysisReport(
            projectId: $generated->projectId,
            laravelVersion: $generated->laravelVersion,
            packageVersion: $generated->packageVersion,
            results: $generated->results,
            totalExecutionTime: $generated->totalExecutionTime,
            analyzedAt: $generated->analyzedAt,
            metadata: $generated->metadata,
            suppressedIssues: $suppressed,
            configuration: $generated->configuration,
            parserCompatibility: $generated->parserCompatibility,
            parseFailures: $parseFailures,
        );
    }

    /**
     * @return array<string, mixed>
     */
    private function payload(AnalysisReport $report): array
    {
        return (new Reporter)->toApi($report);
    }
}
