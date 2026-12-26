package App::Baphomet::Parser;

use v5.40;
# log data is raw bytes of unknown encoding... under unicode_strings \s, \w,
# lc, and /i would read a high byte as a Latin-1 character, so it stays off
no feature 'unicode_strings';
use Ref::Util                          qw( is_plain_arrayref is_plain_hashref );
use App::Baphomet::Parser::ApacheError ();
use App::Baphomet::Parser::BSDSyslog   ();
use App::Baphomet::Parser::HTTPAccess  ();
use App::Baphomet::Parser::IETFSyslog  ();
use App::Baphomet::Parser::Journal     ();
use App::Baphomet::Parser::JSON        ();
use App::Baphomet::Parser::JSONSyslog  ();
use App::Baphomet::Parser::NginxError  ();
use App::Baphomet::Parser::Raw         ();
use App::Baphomet::Parser::Syslog      ();
use JSON::MaybeXS                      qw( decode_json );

=pod

=head1 NAME

App::Baphomet::Parser - Log line parser dispatch for Baphomet.

=head1 VERSION

Version 0.0.1

=cut

our $VERSION = '0.0.1';

=head1 SYNOPSIS

    use App::Baphomet::Parser ();

    my $parsed = App::Baphomet::Parser::parse( 'bsd_syslog', $line );

=head1 DESCRIPTION

Maps parser names, as used by the C<parser> key of watchers in the config,
to the parser implementations.

The known parsers are as below.

    - syslog :: RFC 3164, RFC 5424, or syslog-ng JSON output, sniffed per
          line. The right pick when a log's format is unknown or mixed.
          See L<App::Baphomet::Parser::Syslog>.

    - bsd_syslog :: RFC 3164 syslog. See L<App::Baphomet::Parser::BSDSyslog>.

    - ietf_syslog :: RFC 5424 syslog. See L<App::Baphomet::Parser::IETFSyslog>.

    - json_syslog :: The JSON output of syslog-ng, one object per line.
          See L<App::Baphomet::Parser::JSONSyslog>.

    - journal :: The JSON export of the systemd journal, mapped onto the
          syslog shape... the parser for journal watchers. See
          L<App::Baphomet::Parser::Journal>.

    - http_access :: HTTP access logs, both the common and combined
          formats. Hands back its own shape, for http type rules... see
          L<App::Baphomet::Parser::HTTPAccess>.

    - apache_error :: Apache error logs, both the 2.2 and 2.4 shapes.
          For http_error type rules... see
          L<App::Baphomet::Parser::ApacheError>.

    - nginx_error :: nginx error logs. For http_error type rules... see
          L<App::Baphomet::Parser::NginxError>.

    - json :: Generic JSON application logs, whatever the schema, one
          object per line flattened into dotted field paths. For json
          type rules... see L<App::Baphomet::Parser::JSON>.

    - raw :: The no-op escape hatch... the whole line becomes the message.
          For raw type rules... see L<App::Baphomet::Parser::Raw>.

Each syslog parser takes a line and hands back either undef, for a line it
can not make sense of, or a hash with the keys below, any of which other
than format and message may be undef when the line does not carry it.

    - format :: Which grammar parsed the line: bsd_syslog, ietf_syslog,
          json_syslog, or journal.

    - time :: The timestamp, as the raw string from the line.

    - hostname :: The hostname.

    - daemon :: The daemon/program name. This is what the daemons list of
          rules is checked against.

    - pid :: The PID.

    - facility :: The syslog facility. Numeric when derived from a <PRI>,
          the name when from the FreeBSD verbose <facility.level> form.

    - severity :: The numeric syslog severity, 0-7.

    - level :: The severity as a name... emerg, alert, crit, err, warning,
          notice, info, or debug.

    - message :: The message portion of the line, which is what the
          message_regexp entries of rules are matched against.

=head1 FUNCTIONS

=head2 parse

Parses a line via the specified parser. Returns the parsed hash or undef if
the line could not be parsed. Will die if the parser is not a known one.

    my $parsed = App::Baphomet::Parser::parse( $parser, $line );

=cut

my %parsers = (
	'syslog'       => \&App::Baphomet::Parser::Syslog::parse,
	'bsd_syslog'   => \&App::Baphomet::Parser::BSDSyslog::parse,
	'ietf_syslog'  => \&App::Baphomet::Parser::IETFSyslog::parse,
	'json_syslog'  => \&App::Baphomet::Parser::JSONSyslog::parse,
	'journal'      => \&App::Baphomet::Parser::Journal::parse,
	'http_access'  => \&App::Baphomet::Parser::HTTPAccess::parse,
	'apache_error' => \&App::Baphomet::Parser::ApacheError::parse,
	'nginx_error'  => \&App::Baphomet::Parser::NginxError::parse,
	'json'         => \&App::Baphomet::Parser::JSON::parse,
	'raw'          => \&App::Baphomet::Parser::Raw::parse,
);

sub parse {
	my ( $parser, $line ) = @_;

	if ( !defined($parser) || !defined( $parsers{$parser} ) ) {
		die( 'Unknown parser, "' . ( $parser // 'undef' ) . '"' );
	}

	return $parsers{$parser}->($line);
}

=head2 is_known

Returns true if the passed parser name is a known one.

    if ( App::Baphomet::Parser::is_known($parser) ) { ... }

=cut

sub is_known {
	my ($parser) = @_;

	return defined($parser) && defined( $parsers{$parser} ) ? 1 : 0;
}

=head2 severity_name

Returns the name for a numeric syslog severity, 0 through 7... emerg,
alert, crit, err, warning, notice, info, or debug. Returns undef for
anything else. Shared by the syslog family of parsers.

    my $name = App::Baphomet::Parser::severity_name($severity);

=cut

my @severity_names = ( 'emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug' );

my %severity_numbers;
{
	my $number = 0;
	foreach my $name (@severity_names) {
		$severity_numbers{$name} = $number;
		$number++;
	}
	# common alternate spellings
	$severity_numbers{'error'} = 3;
	$severity_numbers{'warn'}  = 4;
	$severity_numbers{'panic'} = 0;
}

sub severity_name {
	my ($severity) = @_;

	if ( !defined($severity) || $severity !~ /^[0-7]$/ ) {
		return undef;
	}

	return $severity_names[$severity];
}

=head2 severity_number

Returns the numeric syslog severity for a name, handling the common
alternate spellings error, warn, and panic. Returns undef for anything
unknown. Shared by the syslog family of parsers.

    my $severity = App::Baphomet::Parser::severity_number($level);

=cut

sub severity_number {
	my ($level) = @_;

	if ( !defined($level) ) {
		return undef;
	}

	return $severity_numbers{ lc($level) };
}

=head2 pri_decompose

Decomposes a syslog PRI into its facility, severity, and level name.
Returns the empty list for anything out of range... the RFC caps the
facility at 23, so a PRI past 191 is not syslog at all and the caller
should regard the line as unparsed. Shared by the syslog family of
parsers.

    my ( $facility, $severity, $level ) = App::Baphomet::Parser::pri_decompose($pri);

=cut

sub pri_decompose {
	my ($pri) = @_;

	if ( !defined($pri) || $pri !~ /^\d+$/ || $pri > 191 ) {
		return ();
	}

	my $severity = $pri % 8;
	return ( int( $pri / 8 ), $severity, severity_name($severity) );
} ## end sub pri_decompose

=head2 decode_json_line

Decodes a line expected to be a JSON object, returning the hash or undef
for anything else... undef, not brace-led, unparsable, or parsing to a
non-hash. The shared prologue of the JSON-shaped parsers.

What it returns is UTF-8 bytes, keys and values both, as the text parsers
return, so the one name is the same string whichever parser read it.

    my $decoded = App::Baphomet::Parser::decode_json_line($line);

=cut

sub decode_json_line {
	my ($line) = @_;

	if ( !defined($line) || $line !~ /^\s*\{/ ) {
		return undef;
	}

	my $decoded;
	eval { $decoded = decode_json($line); };
	if ( $@ || !is_plain_hashref($decoded) ) {
		return undef;
	}

	# only a line with a non-ASCII byte or a \u escape can decode to a
	# non-ASCII character, so every other one is spared the walk
	if ( $line =~ /[^\x00-\x7f]/ || index( $line, '\u' ) >= 0 ) {
		return utf8_bytes($decoded);
	}

	return $decoded;
} ## end sub decode_json_line

=head2 utf8_bytes

Returns a copy of a decoded structure with every string in it, hash keys
included, encoded to UTF-8 bytes. JSON and YAML decode to characters while a
log line is bytes, and the two never compare equal past ASCII. Numbers,
booleans, and undef are left as they are.

    - node :: The decoded value... a hash ref, array ref, or scalar. Has to
          be characters, as bytes would be encoded a second time.

    my $bytes = App::Baphomet::Parser::utf8_bytes( { 'user' => "jos\x{e9}" } );
    # { 'user' => "jos\xc3\xa9" }

=cut

sub utf8_bytes {
	my ($node) = @_;

	if ( is_plain_hashref($node) ) {
		my %bytes;
		foreach my $key ( keys( %{$node} ) ) {
			my $value = utf8_bytes( $node->{$key} );
			utf8::encode($key);
			$bytes{$key} = $value;
		}
		return \%bytes;
	}
	if ( is_plain_arrayref($node) ) {
		return [ map { utf8_bytes($_) } @{$node} ];
	}
	if ( defined($node) && ref($node) eq '' && $node =~ /[^\x00-\x7f]/ ) {
		utf8::encode($node);
	}

	return $node;
} ## end sub utf8_bytes

=head2 known_parsers

Returns a sorted list of the known parser names.

    my @parsers = App::Baphomet::Parser::known_parsers;

=cut

sub known_parsers {
	my @known = sort( keys(%parsers) );

	return @known;
}

1;
