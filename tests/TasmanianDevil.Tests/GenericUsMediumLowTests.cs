using System.Diagnostics;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using FluentAssertions;
using PhoneNumbers;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Recognizers.Generic;
using TasmanianDevil.Recognizers.Us;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Regression tests for the medium- and low-severity findings of the 2026-12-11 code review in the
/// generic and US recognizers (IDs in the comments refer to CODE_REVIEW_2026-12-11.md).
/// </summary>
[Collection(TimingSensitive.Name)]
public class GenericUsMediumLowTests
{
    private static readonly string[] All = [];

    // the substrings the default engine reports as the given entity type
    private static List<string> Detect(string text, string entityType, params string[] countries)
    {
        using var engine = new PiiEngine(new PiiOptions { Countries = countries });
        return [.. engine.Analyze(text).Where(r => r.EntityType == entityType).Select(r => text[r.Start..r.End])];
    }

    // ---- GEN-4: a bare word.word is not a URL just because the last word is also a top-level domain ----

    [Theory]

    // member access and method calls
    [InlineData("Use obj.id and self.name in code")]
    [InlineData("if (user.email == null) return user.name;")]
    [InlineData("const el = document.body; el.style.top = rect.top + 'px';")]
    [InlineData("for item in items: print(item.id, item.name, item.date)")]
    [InlineData("row.id = next.id; row.group = parent.group; row.zone = tz.zone")]
    [InlineData("this.name = name; this.email = email; this.host = host; this.link = link;")]
    [InlineData("logger.info(\"started\"); console.info(msg); app.run(debug=True)")]
    [InlineData("plt.show() and model.fit(x, y) then torch.cat(parts) and requests.post(endpoint, data)")]
    [InlineData("today = date.today(); now = datetime.now(); x = Date.now()")]
    [InlineData("import os.path; from typing import List; np.int and df.info()")]
    [InlineData("customer.contact and order.report plus invoice.tax or account.credit")]
    [InlineData("event.target.name, e.target.id, window.location.host, request.user.id")]
    [InlineData("response.data.page, config.app, state.team, player.game")]
    [InlineData("color = colors.red if ok else colors.black; theme.blue; palette.green")]
    [InlineData("button.click and form.post without calling them")]
    [InlineData("node.new, list.one, self.work, self.life, obj.live, item.best")]
    [InlineData("struct.pack and array.fit and frame.center and view.space and scene.world")]
    [InlineData("foo.bar baz.cat x.dog y.car z.fun")]
    [InlineData("media.video, media.audio, item.photo, item.media, item.review, item.reviews")]
    [InlineData("server.network, node.tools, self.support, ctx.events, err.codes, obj.property, obj.properties")]
    [InlineData("pkg.build, mod.plus, api.rest, cli.help, cal.day, job.download, env.global, path.parts, map.place, fs.watch")]
    [InlineData("wallet.cash, room.chat, deck.cards, user.city, user.company, user.family")]
    [InlineData("var n = recognizer.Name; using System.Net; HttpMethod.Post")]

    // file names
    [InlineData("see report.docx and README.md")]
    [InlineData("open index.html, main.py, app.js, run.sh, lib.rs, libfoo.so, data.zip, notes.txt")]
    [InlineData("edit src/main.py and docs/README.md then run ./scripts/deploy.sh")]
    [InlineData("main.rs:10:5 error, app.py:42 warning, build.sh:3: syntax error")]
    [InlineData("see README.md#installation and CHANGELOG.md for details")]
    [InlineData("the files report.docx and data.json are attached")]
    [InlineData("compile foo.cc and bar.mm with parser.ml; load Module.pm; print page.ps; apply main.tf")]
    [InlineData("Safari.app and Setup.app were moved; clip.mov is the video; id_rsa.pub is the key; setup.cab")]
    [InlineData("player.gd script, /usr/lib/libssl.so.3, python3 manage.py migrate")]
    [InlineData("see the link in README.md and the site config in settings.py")]

    // prose
    [InlineData("That is the end of the sentence.No space follows")]
    [InlineData("That is the end.Call me tomorrow")]
    [InlineData("version 1.2.3 of the tool, e.g. this one")]
    [InlineData("Hello Mr.Smith and Dr.Jones, i.e. the doctors")]
    [InlineData("at 5p.m. we meet; the U.S. and the U.K. agreed")]
    [InlineData(@"C:\Users\jane\notes and std::vector, ratio 3:2, time 12:30:45")]
    [InlineData("price is 3.50 and pi is 3.14159; section 2.1.a applies")]
    [InlineData("see fig.3 and eq.12 on p.45")]
    public void Url_ShouldNotBeReported_ForCodeFileNamesAndProse(string text)
    {
        Detect(text, PiiEntities.Url).Should().BeEmpty();
    }

    [Theory]

    // an unambiguous top-level domain needs nothing else
    [InlineData("visit example.com today", "example.com")]
    [InlineData("docs are on docs.python.org now", "docs.python.org")]
    [InlineData("see example.co.uk.", "example.co.uk")]
    [InlineData("our shop is acme.de, not acme.fr", "acme.de|acme.fr")]
    [InlineData("shop at mystore.store today", "mystore.store")]
    [InlineData("portal.acme.io is down", "portal.acme.io")]
    [InlineData("ask on claude.ai or perplexity.ai", "claude.ai|perplexity.ai")]
    [InlineData("kup na allegro.pl dzisiaj", "allegro.pl")]
    [InlineData("order from amazon.in or flipkart.com", "amazon.in|flipkart.com")]
    [InlineData("check acme.dev and acme.xyz", "acme.dev|acme.xyz")]
    [InlineData("short link bit.ly/3xYzAbC here", "bit.ly/3xYzAbC")]
    [InlineData("message me at t.me/janedoe", "t.me/janedoe")]
    [InlineData("VISIT EXAMPLE.COM TODAY", "EXAMPLE.COM")]

    // an ambiguous one with a www. prefix, a path or a registry second level
    [InlineData("www.acme.app is our site", "www.acme.app")]
    [InlineData("read more at www.acme.sh", "www.acme.sh")]
    [InlineData("see notion.so/acme/Plan-123", "notion.so/acme/Plan-123")]
    [InlineData("deployed at acme.vercel.app/dashboard", "acme.vercel.app/dashboard")]
    [InlineData("b92.rs/vesti is a Serbian news page", "b92.rs/vesti")]
    [InlineData("the service on acme.id:8443/status is up", "acme.id:8443/status")]
    [InlineData("see tokopedia.co.id for prices", "tokopedia.co.id")]
    [InlineData("pay on banco.com.py today", "banco.com.py")]

    // an ambiguous one named as a site by the words before it
    [InlineData("our website is acme.id", "acme.id")]
    [InlineData("her homepage: janedoe.name", "janedoe.name")]
    [InlineData("the domain acme.app expires soon", "acme.app")]
    [InlineData("URL: docs.acme.rs", "docs.acme.rs")]

    // a scheme settles it whatever the host
    [InlineData("clone https://example.com/repo/README.md now", "https://example.com/repo/README.md")]
    [InlineData("open http://main.py please", "http://main.py")]
    public void Url_ShouldBeReported_ForBareHosts(string text, string expected)
    {
        Detect(text, PiiEntities.Url).Should().Equal(expected.Split('|'));
    }

    [Fact]
    public void Url_AmbiguousBareHost_ShouldCarryALowScore_RatherThanBeDropped()
    {
        var recognizer = new UrlRecognizer();

        var weak = recognizer.Analyze("see user.id and README.md", All);
        var strong = recognizer.Analyze("see example.com", All);

        weak.Should().HaveCount(2).And.OnlyContain(r => r.Score < 0.4 && r.Score > 0);
        weak.Should().OnlyContain(r => r.AnalysisExplanation!.Score == r.Score);
        strong.Should().ContainSingle().Which.Score.Should().Be(0.5);
    }

    [Fact]
    public void Url_AmbiguousTopLevelDomains_ShouldAllBeKnownTopLevelDomains()
    {
        TopLevelDomains.AmbiguousDomains.Should().NotBeEmpty()
            .And.OnlyContain(tld => TopLevelDomains.Contains(tld) && TopLevelDomains.IsAmbiguous(tld.ToUpperInvariant()));
    }

    // ---- GEN-10: the span of a URL is the URL, not the quotes or punctuation around it ----

    [Fact]
    public void Url_InsideJsonText_ShouldLeaveTheJsonValid()
    {
        using var engine = new PiiEngine();

        var redacted = engine.Anonymize("""{"url":"https://example.com/a?b=1","site":"www.example.org","n":1}""").Text;

        redacted.Should().Be("""{"url":"<URL>","site":"<URL>","n":1}""");
        using var document = JsonDocument.Parse(redacted);
        document.RootElement.GetProperty("n").GetInt32().Should().Be(1);
    }

    [Theory]
    [InlineData("see https://example.com/a.", "https://example.com/a")]
    [InlineData("see https://example.com/a, then", "https://example.com/a")]
    [InlineData("is it https://example.com/a?", "https://example.com/a")]
    [InlineData("see 'example.com', and \"example.org\".", "example.com|example.org")]
    [InlineData("(www.example.org/page)", "www.example.org/page")]
    public void Url_ShouldNotIncludeSurroundingQuotesOrPunctuation(string text, string expected)
    {
        Detect(text, PiiEntities.Url).Should().Equal(expected.Split('|'));
    }

    // ---- GEN-5 / GEN-12: Bitcoin addresses per BIP-173 / BIP-350 and Base58Check ----

    [Theory]

    // BIP-173 and BIP-350 test vectors (valid segwit addresses)
    [InlineData("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4")]
    [InlineData("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7")]
    [InlineData("bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y")]
    [InlineData("BC1SW50QGDZ25J")]
    [InlineData("bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs")]
    [InlineData("tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy")]
    [InlineData("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c")]
    [InlineData("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")]

    // the same P2WPKH address in lower case, and legacy addresses on mainnet and testnet
    [InlineData("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")]
    [InlineData("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")]
    [InlineData("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")]
    [InlineData("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn")]
    [InlineData("2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc")]
    public void Crypto_ShouldDetectValidAddresses_InsideASentence(string address)
    {
        Detect($"please send it to {address}, thanks", PiiEntities.Crypto).Should().Equal(address);
        Detect($"wallet:{address}.", PiiEntities.Crypto).Should().Equal(address);
    }

    [Theory]

    // BIP-173 / BIP-350 test vectors (invalid segwit addresses)
    [InlineData("tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty")]                              // unknown prefix
    [InlineData("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5")]                              // bad checksum
    [InlineData("BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2")]                              // witness version 17
    [InlineData("bc1rw5uspcuh")]                                                            // program too short
    [InlineData("bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90")] // program too long
    [InlineData("BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P")]                                    // v0 program of 16 bytes
    [InlineData("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7")]          // mixed case
    [InlineData("bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du")]                                   // too much padding
    [InlineData("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv")]          // non-zero padding
    [InlineData("bc1gmk9yu")]                                                               // no data
    [InlineData("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd")]          // v1 with a Bech32 checksum
    [InlineData("tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf")]          // v2 with a Bech32 checksum
    [InlineData("BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL")]          // v16 with a Bech32 checksum
    [InlineData("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh")]                              // v0 with a Bech32m checksum
    [InlineData("tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47")]          // v0 with a Bech32m checksum
    [InlineData("bc1pw5dgrnzv")]                                                            // program of 1 byte
    [InlineData("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav")] // program of 41 bytes

    // legacy addresses
    [InlineData("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb")]                                      // bad checksum
    [InlineData("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNaZZ")]                                    // extra characters
    [InlineData("x1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")]                                     // part of a longer token
    [InlineData("1a1zp1ep5qgefi2dmptftl5slmv7divfna")]                                      // case changed
    public void Crypto_ShouldRejectInvalidAddresses(string address)
    {
        Detect($"please send it to {address}, thanks", PiiEntities.Crypto).Should().BeEmpty();
        new CryptoRecognizer().ValidateResult(address).Should().BeFalse();
    }

    // every reason for rejecting a segwit address, each on an address whose checksum is correct, so
    // the rule under test is the only thing wrong with it
    [Theory]
    [InlineData("bc", 0, 20, false, true)]      // P2WPKH
    [InlineData("bc", 0, 32, false, true)]      // P2WSH
    [InlineData("tb", 0, 20, false, true)]
    [InlineData("bc", 1, 32, true, true)]       // P2TR
    [InlineData("bc", 16, 2, true, true)]
    [InlineData("bc", 16, 40, true, true)]      // the longest address: 74 characters
    [InlineData("bc", 0, 20, true, false)]      // version 0 must use Bech32
    [InlineData("bc", 1, 32, false, false)]     // version 1 must use Bech32m
    [InlineData("bc", 17, 32, true, false)]     // no such witness version
    [InlineData("bc", 0, 21, false, false)]     // version 0 programs are 20 or 32 bytes
    [InlineData("bc", 1, 1, true, false)]       // a program is at least 2 bytes
    [InlineData("bc", 1, 41, true, false)]      // and at most 40
    [InlineData("ltc", 0, 20, false, false)]    // not Bitcoin
    [InlineData("bcrt", 0, 20, false, false)]
    public void Crypto_ShouldApplyEverySegwitRule(string prefix, int version, int programLength, bool bech32m, bool valid)
    {
        var program = Enumerable.Range(1, programLength).Select(i => (byte)(i * 37)).ToArray();
        var address = EncodeSegwit(prefix, version, program, bech32m);

        Detect($"pay {address} now", PiiEntities.Crypto).Should().Equal(valid ? [address] : []);
        Detect($"pay {address.ToUpperInvariant()} now", PiiEntities.Crypto).Should().Equal(valid ? [address.ToUpperInvariant()] : []);

        // one letter in the other case makes it mixed case, which is never valid
        var letter = address.Length - 1;
        while (!char.IsAsciiLetter(address[letter]))
        {
            letter--;
        }

        var mixed = string.Concat(address.AsSpan(0, letter), address.Substring(letter, 1).ToUpperInvariant(), address.AsSpan(letter + 1));
        Detect($"pay {mixed} now", PiiEntities.Crypto).Should().BeEmpty();
    }

    [Fact]
    public void Crypto_ShouldOnlyAcceptBitcoinVersionBytes_AndTwentyByteHashes()
    {
        var recognizer = new CryptoRecognizer();
        var hash = Enumerable.Range(1, 20).Select(i => (byte)(i * 11)).ToArray();

        // P2PKH and P2SH on mainnet and testnet; every other version byte belongs to something else
        for (var version = 0; version < 256; version++)
        {
            var address = EncodeBase58Check([(byte)version, .. hash]);
            recognizer.ValidateResult(address).Should().Be(version is 0x00 or 0x05 or 0x6F or 0xC4, $"version byte {version}");
        }

        recognizer.ValidateResult(EncodeBase58Check([0x00, .. hash[..19]])).Should().BeFalse("the hash is 19 bytes");
        recognizer.ValidateResult(EncodeBase58Check([0x00, .. hash, 0x01])).Should().BeFalse("the hash is 21 bytes");

        var real = EncodeBase58Check([0x00, .. hash]);
        Detect($"send to {real} today", PiiEntities.Crypto).Should().Equal(real);
    }

    // ---- GEN-6: IPv4 octets are decimal, zero-padded or not ----

    [Theory]
    [InlineData("host 10.0.0.08 is up", "10.0.0.08")]
    [InlineData("host 192.168.001.009 is up", "192.168.001.009")]
    [InlineData("host 010.001.002.003 is up", "010.001.002.003")]
    [InlineData("from 192.168.1.1 to 255.255.255.255", "192.168.1.1|255.255.255.255")]
    [InlineData("subnet 10.0.0.0/8 and 2001:db8::/32", "10.0.0.0/8|2001:db8::/32")]
    [InlineData("mapped ::ffff:192.168.001.009 here", "::ffff:192.168.001.009")]
    [InlineData("loopback ::1 and link-local fe80::1%eth0", "::1|fe80::1%eth0")]
    public void Ip_ShouldDetectAddresses_WithOrWithoutLeadingZeros(string text, string expected)
    {
        Detect(text, PiiEntities.IpAddress).Should().Equal(expected.Split('|'));
    }

    [Theory]
    [InlineData("build 1.2.3.256 failed")]
    [InlineData("code 999.1.1.1 is not an address")]
    [InlineData("Shipping :: Returns policy")]
    [InlineData("std::vector and Foo::Bar")]
    [InlineData("ratio 3:2 at 12:30:45")]
    public void Ip_ShouldNotDetectOrdinaryText(string text)
    {
        Detect(text, PiiEntities.IpAddress).Should().BeEmpty();
    }

    [Theory]
    [InlineData("1.2.3", true)]
    [InlineData("1.2.3.4.5", true)]
    [InlineData("1.2.3.1234", true)]
    [InlineData("1..3.4", true)]
    [InlineData("1.2.3.256", true)]
    [InlineData("001.002.003.004", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::ffff:1.2.3.256", true)]
    [InlineData("::ffff:01.02.03.04", false)]
    [InlineData("12345::1", true)]
    public void Ip_InvalidateResult_ShouldParseOctetsAsDecimal(string candidate, bool invalid)
    {
        new IpRecognizer().InvalidateResult(candidate).Should().Be(invalid);
    }

    // ---- GEN-7: e-mail domains and bounds (fixed with the high-severity findings; pinned here) ----

    [Theory]
    [InlineData("write to a@foo--bar.com today", "a@foo--bar.com")]
    [InlineData("write to bob@xn--bcher-kva.xn--p1ai today", "bob@xn--bcher-kva.xn--p1ai")]
    [InlineData("file john@example.com-backup was kept", "john@example.com")]
    [InlineData("name=john@example.com&x=1", "john@example.com")]
    [InlineData("see https://x.com/path/email=john@example.com", "john@example.com")]
    [InlineData("(john@example.com).", "john@example.com")]
    public void Email_ShouldBeDetectedWithExactBounds(string text, string expected)
    {
        Detect(text, PiiEntities.EmailAddress).Should().Equal(expected);
    }

    [Theory]
    [InlineData("meet @ noon, or at 5@")]
    [InlineData("user@localhost and a@b")]
    [InlineData("price @2.50 each")]
    public void Email_ShouldNotDetectOrdinaryText(string text)
    {
        Detect(text, PiiEntities.EmailAddress).Should().BeEmpty();
    }

    // ---- GEN-8: phone regions, validation and cost ----

    [Fact]
    public void Phone_Regions_ShouldFollowTheSelectedCountries()
    {
        static IReadOnlyList<string> Regions(RecognizerRegistry registry) =>
            registry.Recognizers.OfType<PhoneRecognizer>().Single().SupportedRegions;

        Regions(PiiRecognizers.CreateDefaultRegistry()).Should().Equal(PhoneRecognizer.DefaultRegions);
        Regions(PiiRecognizers.CreateRegistry("en", ["es", "NL", "it", "gb", "de"]))
            .Should().Equal([.. PhoneRecognizer.DefaultRegions, "ES", "NL", "IT"]);
    }

    [Theory]
    [InlineData("llama al 612 345 678 hoy", "612 345 678", "es")]
    [InlineData("fijo 912 345 678 de Madrid", "912 345 678", "ES")]
    [InlineData("bel gratis 0800 0224 vandaag", "0800 0224", "nl")]
    public void Phone_NationalFormat_ShouldBeDetected_WhenItsCountryIsSelected(string text, string number, string country)
    {
        Detect(text, PiiEntities.PhoneNumber).Should().NotContain(number, "the format is not valid in a default region");
        Detect(text, PiiEntities.PhoneNumber, country).Should().Equal(number);
    }

    [Theory]
    [InlineData("call (212) 555-0182 today", "(212) 555-0182")]
    [InlineData("ring 020 7946 0958 today", "020 7946 0958")]
    [InlineData("fax +48 22 123 45 67 today", "+48 22 123 45 67")]
    [InlineData("call 212-555-0182 ext. 55 now", "212-555-0182 ext. 55")]
    [InlineData("call 212-555-0182 extension 1234 now", "212-555-0182 extension 1234")]
    [InlineData("numbers: 212-555-0182, 212-555-0199; +44 20 7946 0958.", "212-555-0182|212-555-0199|+44 20 7946 0958")]
    [InlineData("tel:+1-212-555-0182", "+1-212-555-0182")]
    public void Phone_ShouldDetectNumbers_InsideASentence(string text, string expected)
    {
        Detect(text, PiiEntities.PhoneNumber).Should().Equal(expected.Split('|'));
    }

    [Theory]
    [InlineData("we met 3 times in 2024 at 12:30")]
    [InlineData("version 1.2.3, build 77, page 12 of 340")]
    [InlineData("ratio 1:1:1:1 and bits 0+1+0+1")]
    [InlineData("order A2125550182B shipped")]
    [InlineData("room 112 extension wing")]
    public void Phone_ShouldNotDetectOrdinaryText(string text)
    {
        Detect(text, PiiEntities.PhoneNumber).Should().BeEmpty();
    }

    [Fact]
    public void Phone_RegionCodes_ShouldBeCaseInsensitive_AndAcceptUkForGb()
    {
        var recognizer = new PhoneRecognizer(supportedRegions: ["us", "Uk", "gb", "US"]);

        recognizer.SupportedRegions.Should().Equal("US", "GB");
        recognizer.Analyze("ring 020 7946 0958 or (212) 555-0182", All).Should().HaveCount(2);
    }

    [Theory]
    [InlineData("XX")]
    [InlineData("USA")]
    [InlineData("001")]
    [InlineData("")]
    [InlineData(null)]
    public void Phone_ShouldRejectAnUnknownRegion(string? region)
    {
        var act = () => new PhoneRecognizer(supportedRegions: ["US", region!]);

        act.Should().Throw<ArgumentException>().WithParameterName("supportedRegions");
    }

    [Fact]
    public void Phone_ShouldRejectAnEmptyRegionList_AndAnUndefinedLeniency()
    {
        var noRegions = () => new PhoneRecognizer(supportedRegions: []);
        var badLeniency = () => new PhoneRecognizer(leniency: (PhoneNumberUtil.Leniency)99);

        noRegions.Should().Throw<ArgumentException>().WithParameterName("supportedRegions");
        badLeniency.Should().Throw<ArgumentOutOfRangeException>().WithParameterName("leniency");
    }

    // the library is only handed the parts of the text that can hold a number
    [Theory]
    [InlineData("1:1:1:1:1:1:1:1:1:1:1:1")]
    [InlineData("+1+1+1+1+1+1+1+1+1+1+1+1")]
    [InlineData("0a1b2c3d4e5f6a7b8c9d")]
    [InlineData("((((....----    ")]
    [InlineData("see 12, 345 and 67:89")]
    public void Phone_CandidateWindows_ShouldBeEmpty_WhenNoRunHasEnoughDigits(string text)
    {
        PhoneRecognizer.CandidateWindows(text).Should().BeEmpty();
    }

    [Fact]
    public void Phone_CandidateWindows_ShouldCoverTheNumberItsExtensionAndOneCharacterBefore()
    {
        const string text = "junk 1:2:3 then call 212-555-0182 ext. 55 now and nothing else for a long while after that";

        var window = PhoneRecognizer.CandidateWindows(text).Should().ContainSingle().Subject;

        text[window.Start..window.End].Should().StartWith("l 212-555-0182 ext. 55 now");
        window.End.Should().BeLessThan(text.Length);
    }

    [Fact]
    public void Phone_MinDigits_ShouldNotExceedTheShortestNumberTheLibraryKnows()
    {
        var util = PhoneNumberUtil.GetInstance();
        var regions = util.GetSupportedRegions().Select(util.GetMetadataForRegion);
        var nonGeographic = util.GetSupportedGlobalNetworkCallingCodes().Select(util.GetMetadataForNonGeographicalRegion);

        var shortest = regions.Concat(nonGeographic).Min(metadata => metadata.GeneralDesc.PossibleLengthList.Min());

        PhoneRecognizer.MinDigits.Should().BeLessThanOrEqualTo(shortest);
    }

    // text in which every digit is a candidate number: the library throws and catches an exception
    // for each one it rejects, in every region. Such text must cost far less than the same amount of
    // real phone numbers, not several times more.
    [Theory]
    [InlineData("1:")]
    [InlineData("+1")]
    [InlineData("0a")]
    public void Phone_ShouldNotHandTheLibraryRunsThatCannotBeNumbers(string unit)
    {
        var recognizer = new PhoneRecognizer();
        var noise = string.Concat(Enumerable.Repeat(unit, 100_000));
        var numbers = string.Concat(Enumerable.Repeat("212-555-0182 ", 200_000 / 13));
        recognizer.Analyze(numbers[..1300], All);

        var onNumbers = Stopwatch.StartNew();
        recognizer.Analyze(numbers, All).Should().NotBeEmpty();
        onNumbers.Stop();

        var onNoise = Stopwatch.StartNew();
        recognizer.Analyze(noise, All).Should().BeEmpty();
        onNoise.Stop();

        onNoise.Elapsed.Should().BeLessThan(onNumbers.Elapsed);
    }

    [Theory]
    [InlineData("1:")]
    [InlineData("+1")]
    [InlineData("1 ")]
    [InlineData("1.")]
    [InlineData("1(")]
    [InlineData("12:34 ")]
    [InlineData("1234567:")]
    [InlineData("12345 x")]
    [InlineData("212-555-0182 ")]
    [InlineData("+1 212 555 0182 ext 5 ")]
    [InlineData("1234 5678 9012 3456\n")]
    public void Phone_ShouldScaleLinearly(string unit)
    {
        var recognizer = new PhoneRecognizer();
        string Build(int length) => string.Concat(Enumerable.Repeat(unit, length / unit.Length));

        AssertScalesLinearly(length => recognizer.Analyze(Build(length), All), 20_000);
    }

    // ---- GEN-15: a plain run of digits is a phone number only when something says so ----

    [Theory]
    [InlineData("order 2125550182 shipped")]
    [InlineData("number 2125550182 here")]              // "number" says nothing about what kind of number
    [InlineData("request took 1702300000 ms")]          // epoch seconds
    [InlineData("ts=1765411200 level=info")]
    [InlineData("id=1234567890")]
    [InlineData("session 4155550132 expired")]
    public void Phone_ShouldNotReportAPlainRunOfDigits_WithoutContext(string text)
    {
        using var engine = new PiiEngine();

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.PhoneNumber);
    }

    [Theory]
    [InlineData("call 2125550182 today", "2125550182")]
    [InlineData("phone: 2125550182", "2125550182")]
    [InlineData("my cell is 4155550132", "4155550132")]
    [InlineData("tel 442079460958", "442079460958")]
    [InlineData("WhatsApp 2125550182", "2125550182")]
    public void Phone_ShouldReportAPlainRunOfDigits_WithContext(string text, string expected)
    {
        using var engine = new PiiEngine();

        engine.Analyze(text).Should().ContainSingle(r => r.EntityType == PiiEntities.PhoneNumber)
            .Which.Should().Match<RecognizerResult>(r => text.Substring(r.Start, r.End - r.Start) == expected);
    }

    [Theory]
    [InlineData("reach me on +12125550182 ok", "+12125550182")]
    [InlineData("reach me on (212) 555-0182 ok", "(212) 555-0182")]
    [InlineData("reach me on 212-555-0182 ok", "212-555-0182")]
    [InlineData("reach me on 212 555 0182 ok", "212 555 0182")]
    [InlineData("reach me on 212.555.0182 ok", "212.555.0182")]
    [InlineData("erreichbar unter 0171 1234567 ok", "0171 1234567")]
    [InlineData("erreichbar unter 01711234567 ok", "01711234567")]       // national format: leading 0
    [InlineData("reach me on 020 7946 0958 ok", "020 7946 0958")]
    public void Phone_ShouldReportANumberWrittenAsAPhoneNumber_WithoutContext(string text, string expected)
    {
        using var engine = new PiiEngine();

        var result = engine.Analyze(text).Should().ContainSingle(r => r.EntityType == PiiEntities.PhoneNumber).Subject;

        text.Substring(result.Start, result.End - result.Start).Should().Be(expected);
        result.Score.Should().Be(new PiiOptions().ScoreThreshold);
    }

    [Fact]
    public void Phone_ShouldUseTheFieldNameAsContext_ForNumbersInJson()
    {
        using var engine = new PiiEngine();

        var redacted = engine.AnonymizeJson("""{"phone":2125550182,"ts":1702300000,"mobile":"4155550132","contact":{"tel":442079460958},"id":2125550182}""");

        redacted.Should().Be("""{"phone":"<PHONE_NUMBER>","ts":1702300000,"mobile":"<PHONE_NUMBER>","contact":{"tel":"<PHONE_NUMBER>"},"id":2125550182}""");
    }

    [Fact]
    public void Phone_ShouldRarelyReportARandomInteger()
    {
        using var engine = new PiiEngine();
        var random = new Random(20261211);
        var reported = 0;

        for (var i = 0; i < 2000; i++)
        {
            var value = random.NextInt64(1_000_000, 100_000_000_000);
            if (engine.Analyze($"Order {value} shipped").Any(r => r.EntityType == PiiEntities.PhoneNumber))
            {
                reported++;
            }
        }

        reported.Should().Be(0, "the review measured 87% of random 10-digit numbers reported as phone numbers");
    }

    // ---- GEN-9: a one-digit checksum is a reason to reject, not a reason to believe ----

    [Fact]
    public void WeakChecksums_ShouldNeverLiftABareNumberOverTheThreshold()
    {
        var threshold = new PiiOptions().ScoreThreshold;
        var random = new Random(20261211);
        var aba = new AbaRoutingRecognizer();
        var npi = new UsNpiRecognizer();
        var dea = new MedicalLicenseRecognizer();
        const string letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        var passed = 0;

        for (var i = 0; i < 20_000; i++)
        {
            var nine = random.Next(0, 1_000_000_000).ToString("D9", CultureInfo.InvariantCulture);
            var ten = random.NextInt64(1_000_000_000, 3_000_000_000).ToString(CultureInfo.InvariantCulture);
            var code = $"{letters[random.Next(26)]}{letters[random.Next(26)]}{random.Next(0, 10_000_000).ToString("D7", CultureInfo.InvariantCulture)}";
            string[] texts = [nine, $"{nine[..4]}-{nine[4..8]}-{nine[8..]}", ten, $"{ten[..4]} {ten[4..7]} {ten[7..]}", code];

            foreach (var text in texts)
            {
                var results = aba.Analyze(text, All).Concat(npi.Analyze(text, All)).Concat(dea.Analyze(text, All)).ToList();
                results.Where(r => r.Score >= threshold).Should().BeEmpty();
                passed += results.Count;
            }
        }

        // the checksums do pass for a share of random numbers - that is the point
        passed.Should().BeGreaterThan(1_000);
    }

    [Theory]
    [InlineData("order 122105155 shipped", "ABA_ROUTING_NUMBER")]
    [InlineData("invoice 1221-0515-5 paid", "ABA_ROUTING_NUMBER")]
    [InlineData("ticket 1234567893 closed", "US_NPI")]
    [InlineData("ticket 1234 567 893 closed", "US_NPI")]
    [InlineData("part AB1234563 in stock", "MEDICAL_LICENSE")]
    [InlineData("gift certificate AB1234563 redeemed", "MEDICAL_LICENSE")]
    [InlineData("please provide 1234567893 by Friday", "US_NPI")]
    public void WeakChecksums_ShouldNotBeReportedWithoutContext(string text, string entityType)
    {
        Detect(text, entityType).Should().BeEmpty();
    }

    [Theory]
    [InlineData("routing 122105155 for the wire", "122105155", "ABA_ROUTING_NUMBER")]
    [InlineData("Routing number: 021000021", "021000021", "ABA_ROUTING_NUMBER")]
    [InlineData("ABA 1221-0515-5", "1221-0515-5", "ABA_ROUTING_NUMBER")]
    [InlineData("ABA/RTN: 122105155", "122105155", "ABA_ROUTING_NUMBER")]
    [InlineData("NPI 1234567893 on the claim", "1234567893", "US_NPI")]
    [InlineData("NPI: 1234 567 893", "1234 567 893", "US_NPI")]
    [InlineData("National Provider Identifier 1234567893", "1234567893", "US_NPI")]
    [InlineData("billing provider number 1234567893", "1234567893", "US_NPI")]
    [InlineData("provider ID: 1234567893", "1234567893", "US_NPI")]
    [InlineData("DEA AB1234563 on file", "AB1234563", "MEDICAL_LICENSE")]
    [InlineData("DEA# F91234563", "F91234563", "MEDICAL_LICENSE")]
    [InlineData("DEA registration number: ab1234563", "ab1234563", "MEDICAL_LICENSE")]
    [InlineData("prescriber BJ1234563 signed", "BJ1234563", "MEDICAL_LICENSE")]
    [InlineData("medical licence AB1234563", "AB1234563", "MEDICAL_LICENSE")]
    [InlineData("medical license no. AB1234563", "AB1234563", "MEDICAL_LICENSE")]
    public void WeakChecksums_ShouldBeReportedWithContext(string text, string value, string entityType)
    {
        Detect(text, entityType).Should().Equal(value);
    }

    [Theory]
    [InlineData("routing 122105156")]       // checksum
    [InlineData("routing 000000000")]       // all zeros passes the checksum
    [InlineData("aba 0000-0000-0")]
    [InlineData("routing 421051557")]       // checksum passes, but no Federal Reserve prefix is 42
    [InlineData("routing 991000028")]
    [InlineData("routing 1221051557")]      // ten digits
    public void Aba_ShouldRejectImpossibleNumbers_EvenWithContext(string text)
    {
        Detect(text, "ABA_ROUTING_NUMBER").Should().BeEmpty();
    }

    [Theory]
    [InlineData("00", true)]    // US government
    [InlineData("01", true)]    // Federal Reserve districts 01-12
    [InlineData("12", true)]
    [InlineData("21", true)]    // thrift institutions 21-32
    [InlineData("32", true)]
    [InlineData("61", true)]    // electronic transactions 61-72
    [InlineData("72", true)]
    [InlineData("80", true)]    // traveller's cheques
    [InlineData("13", false)]
    [InlineData("20", false)]
    [InlineData("33", false)]
    [InlineData("60", false)]
    [InlineData("73", false)]
    [InlineData("81", false)]
    public void Aba_ShouldCheckTheFederalReservePrefix(string prefix, bool assigned)
    {
        // a correct checksum on every number, so only the prefix differs
        var body = prefix + "105155";
        int[] weights = [3, 7, 1, 3, 7, 1, 3, 7];
        var sum = body.Select((c, i) => (c - '0') * weights[i]).Sum();
        var number = body + ((10 - (sum % 10)) % 10).ToString(CultureInfo.InvariantCulture);

        new AbaRoutingRecognizer().ValidateResult(number).Should().Be(assigned ? null : false);
        Detect($"routing {number} for the wire", PiiEntities.AbaRoutingNumber).Should().Equal(assigned ? [number] : []);
    }

    [Theory]
    [InlineData("order RD12345637")]            // the nine characters are part of a longer token
    [InlineData("dea XAB1234563")]
    [InlineData("dea AB12345630")]
    [InlineData("dea IB1234563")]               // I is not a registrant type
    [InlineData("dea AB1234560")]               // check digit
    [InlineData("dea A-B1234563")]
    public void Dea_ShouldRejectImpossibleNumbers_EvenWithContext(string text)
    {
        Detect(text, "MEDICAL_LICENSE").Should().BeEmpty();
    }

    [Theory]
    [InlineData("npi 1234567890")]              // checksum
    [InlineData("npi 3234567891")]              // an NPI starts with 1 or 2
    [InlineData("npi 12345678931")]             // eleven digits
    [InlineData("npi 1111111112")]              // one digit repeated
    public void Npi_ShouldRejectImpossibleNumbers_EvenWithContext(string text)
    {
        Detect(text, "US_NPI").Should().BeEmpty();
    }

    // ---- GEN-11: an ITIN is an ITIN, and no SSN starts with 9 ----

    [Theory]
    [InlineData("my ITIN is 912-70-1234 as filed")]
    [InlineData("the number 912-70-1234 was given")]
    [InlineData("the number 912 88 1234 was given")]
    [InlineData("taxpayer id 999-99-1234")]
    [InlineData("ssn 912-70-1234")]
    public void Itin_ShouldBeLabelledItin_NotSsn(string text)
    {
        using var engine = new PiiEngine();

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.UsSsn);
        engine.Anonymize(text).Text.Should().Contain("<US_ITIN>").And.NotContainAny("912", "999-99");
    }

    [Theory]
    [InlineData("ssn 900-12-3456")]     // area 900-999 is never issued, and group 12 is not an ITIN group
    [InlineData("ssn 987-65-4320")]
    [InlineData("ssn 912345678")]
    [InlineData("ssn 666-12-3456")]
    [InlineData("ssn 000-12-3456")]
    [InlineData("ssn 123-00-4567")]
    [InlineData("ssn 123-45-0000")]
    [InlineData("ssn 078-05-1120")]
    public void Ssn_ShouldRejectNumbersThatAreNeverIssued(string text)
    {
        Detect(text, PiiEntities.UsSsn).Should().BeEmpty();
    }

    [Theory]
    [InlineData("my SSN is 856-45-6789, ok", "856-45-6789")]
    [InlineData("the number 856-45-6789 was given", "856-45-6789")]
    [InlineData("my social is 856456789", "856456789")]
    [InlineData("SS# 856456789", "856456789")]
    [InlineData("Soc. Sec. No. 856456789", "856456789")]
    [InlineData("social security number: 856 45 6789", "856 45 6789")]
    [InlineData("SSNs: 856456789", "856456789")]
    public void Ssn_ShouldBeDetected_InsideASentence(string text, string expected)
    {
        Detect(text, PiiEntities.UsSsn).Should().Equal(expected);
    }

    [Theory]
    [InlineData("ITIN 912701234", "912701234")]
    [InlineData("ITINs: 912-70-1234", "912-70-1234")]
    [InlineData("tax id 912701234", "912701234")]
    [InlineData("Tax ID: 912701234", "912701234")]
    [InlineData("TIN 912701234", "912701234")]
    [InlineData("taxpayer identification number 912701234", "912701234")]
    [InlineData("individual taxpayer number 912-701234", "912-701234")]
    public void Itin_ShouldBeDetected_InsideASentence(string text, string expected)
    {
        Detect(text, PiiEntities.UsItin).Should().Equal(expected);
    }

    // ---- GEN-13: an IBAN has a real country code and that country's length (fixed earlier; pinned) ----

    [Theory]
    [InlineData("ZZ", "2100 0418 4502 0005 1332")]      // not a country that issues IBANs
    [InlineData("US", "2100 0418 4502 0005 1332")]
    [InlineData("DE", "3704 0044 0532 0130")]           // a German IBAN has 22 characters, not 20
    [InlineData("DE", "3704 0044 0532 0130 0012")]
    [InlineData("NO", "8601 1117 9471")]                // a Norwegian one 15
    public void Iban_ShouldRejectAValidChecksum_WithAnUnknownCountryOrTheWrongLength(string country, string account)
    {
        var iban = WithIbanCheckDigits(country, account);

        Detect($"pay to {iban} today", PiiEntities.IbanCode).Should().BeEmpty();
    }

    [Theory]
    [InlineData("DE", "3704 0044 0532 0130 00")]
    [InlineData("NO", "8601 1117 947")]
    [InlineData("ES", "2100 0418 4502 0005 1332")]
    public void Iban_ShouldDetectAValidChecksum_WithTheRightLength(string country, string account)
    {
        var iban = WithIbanCheckDigits(country, account);

        Detect($"pay to {iban} today", PiiEntities.IbanCode).Should().Equal(iban);
    }

    // ---- GEN-14: MBI and hardware addresses ----

    [Theory]
    [InlineData("Medicare number 1EG4-TE5-MK73 on the card", "1EG4-TE5-MK73")]
    [InlineData("MBI: 1EG4 TE5 MK73", "1EG4 TE5 MK73")]
    [InlineData("mbi 1EG4TE5MK73", "1EG4TE5MK73")]
    [InlineData("beneficiary 9AA0AA0AA00", "9AA0AA0AA00")]
    [InlineData("the card says 1EG4-TE5-MK73 on it", "1EG4-TE5-MK73")]
    [InlineData("medicare id 1eg4-te5-mk73", "1eg4-te5-mk73")]
    public void Mbi_ShouldBeDetected_InsideASentence(string text, string expected)
    {
        Detect(text, PiiEntities.UsMbi).Should().Equal(expected);
    }

    [Theory]
    [InlineData("mbi 0EG4-TE5-MK73")]       // the first character is 1-9
    [InlineData("mbi 1EG4-TE5 MK73")]       // two different separators
    [InlineData("mbi 1SG4-TE5-MK73")]       // S, L, O, I, B and Z are never used
    [InlineData("mbi 1EG4-TE5-MK7")]
    [InlineData("mbi 1EG4-TE5-MK733")]
    [InlineData("the part 1EG4TE5MK73 is in stock")]    // unformatted and no context
    [InlineData("Medicare covers 12345678901 people")]
    public void Mbi_ShouldNotBeDetected(string text)
    {
        Detect(text, PiiEntities.UsMbi).Should().BeEmpty();
    }

    [Theory]
    [InlineData("device 00:1A:2B:3C:4D:5E joined", "00:1A:2B:3C:4D:5E")]
    [InlineData("device 00-1a-2b-3c-4d-5e joined", "00-1a-2b-3c-4d-5e")]
    [InlineData("device 001a.2b3c.4d5e joined", "001a.2b3c.4d5e")]
    [InlineData("mac:00:1a:2b:3c:4d:5e", "00:1a:2b:3c:4d:5e")]
    [InlineData("src=00:1A:2B:3C:4D:5E, dst=66:77:88:99:AA:BB.", "00:1A:2B:3C:4D:5E|66:77:88:99:AA:BB")]

    // EUI-64, whole
    [InlineData("EUI-64 00-1A-2B-3C-4D-5E-6F-70 assigned", "00-1A-2B-3C-4D-5E-6F-70")]
    [InlineData("node 00:1A:2B:FF:FE:3C:4D:5E joined", "00:1A:2B:FF:FE:3C:4D:5E")]
    [InlineData("node 001a.2bff.fe3c.4d5e joined", "001a.2bff.fe3c.4d5e")]

    // decimal digits only: with a word that says what it is
    [InlineData("MAC address 12:34:56:78:90:12", "12:34:56:78:90:12")]
    [InlineData("ether 08:00:27:12:34:56 txqueuelen 1000", "08:00:27:12:34:56")]
    [InlineData("Physical Address. . . : 08-00-27-12-34-56", "08-00-27-12-34-56")]
    [InlineData("HWaddr 0800.2712.3456", "0800.2712.3456")]
    public void Mac_ShouldBeDetected_InsideASentence(string text, string expected)
    {
        Detect(text, PiiEntities.MacAddress).Should().Equal(expected.Split('|'));
    }

    [Theory]
    [InlineData("time 12:34:56:78:90:12 elapsed")]              // decimal digits only, no context
    [InlineData("lottery 05-12-23-34-41-49 drawn")]
    [InlineData("total 1234.5678.9012 units")]
    [InlineData("seven groups 00:1A:2B:3C:4D:5E:6F here")]      // neither a MAC nor an EUI-64
    [InlineData("nine groups 00:1A:2B:3C:4D:5E:6F:70:81 here")]
    [InlineData("five groups 00:1A:2B:3C:4D here")]
    [InlineData("mixed 00:1A-2B:3C-4D:5E separators")]
    [InlineData("address fe80:00:1a:2b:3c:4d:5e:1 is IPv6")]
    [InlineData("address fe80::00:1a:2b:3c:4d:5e is IPv6")]
    [InlineData("address 00:1a:2b:3c:4d:5e::1 is IPv6")]
    [InlineData("broadcast FF:FF:FF:FF:FF:FF and 00-00-00-00-00-00 and ffff.ffff.ffff")]
    [InlineData("version 1.001a.2b3c.4d5e and 001a.2b3c.4d5e.6f70.8192")]
    [InlineData("hash 00:1A:2B:3C:4D:5EFF")]
    public void Mac_ShouldNotBeDetected(string text)
    {
        Detect(text, PiiEntities.MacAddress).Should().BeEmpty();
    }

    [Theory]
    [InlineData("address fe80:00:1a:2b:3c:4d:5e:1 is IPv6", "fe80:00:1a:2b:3c:4d:5e:1")]
    [InlineData("address fe80::00:1a:2b:3c:4d:5e is IPv6", "fe80::00:1a:2b:3c:4d:5e")]
    [InlineData("address 00:1a:2b:3c:4d:5e::1 is IPv6", "00:1a:2b:3c:4d:5e::1")]
    public void Ipv6_ShouldBeRedactedWhole_WhenItContainsWhatLooksLikeAMac(string text, string address)
    {
        using var engine = new PiiEngine();

        engine.Anonymize(text).Text.Should().Be(text.Replace(address, "<IP_ADDRESS>", StringComparison.Ordinal));
    }

    // ---- CORE-8: context words (the engine now compares whole words; these are the lists) ----

    [Theory]

    // the sentences of the review
    [InlineData("Customer order 123456789 shipped")]
    [InlineData("Application 48392017 was approved")]
    [InlineData("Shipping :: Returns policy")]

    // words that used to be context and say nothing about the number after them
    [InlineData("document 123456789 was archived")]
    [InlineData("travel 123456789 km")]
    [InlineData("United 123456789 departs from the US at noon")]
    [InlineData("the United States had 123456789 voters")]
    [InlineData("Check 12345678 cleared")]
    [InlineData("save 12345678 points")]
    [InlineData("we saved 123456789 rows")]
    [InlineData("debit 12345678 units")]
    [InlineData("public record 48392017")]
    [InlineData("building permit 48392017 was granted")]
    [InlineData("identification 48392017 pending")]
    [InlineData("hard drive 48392017 failed")]
    [InlineData("each individual 912701234 counted")]
    [InlineData("income tax 912701234 dollars")]
    [InlineData("security code 856456789 expired")]
    [InlineData("security deposit 856456789")]
    [InlineData("the association 122105155 members")]
    [InlineData("medical record AB1234563")]
    public void GenericWords_ShouldNotTurnANumberIntoAnIdentifier(string text)
    {
        using var engine = new PiiEngine();

        // a run of digits can still be a valid phone number (see GEN-15); nothing else may be
        // reported, and no context word may have raised its score
        engine.Analyze(text).Should().NotContain(r => r.EntityType != PiiEntities.PhoneNumber || r.Score > new PiiOptions().ScoreThreshold);
    }

    [Theory]
    [InlineData("passport 123456789", "123456789")]
    [InlineData("Passport No. 123456789 issued in Boston", "123456789")]
    [InlineData("passport# C12345678", "C12345678")]
    [InlineData("passports: 123456789", "123456789")]
    [InlineData("US passport number 123456789", "123456789")]
    [InlineData("travel document 123456789", "123456789")]
    [InlineData("passportNumber: 123456789", "123456789")]
    public void UsPassport_ShouldBeDetected_WithAWordThatNamesIt(string text, string expected)
    {
        Detect(text, PiiEntities.UsPassport).Should().Equal(expected);
    }

    [Theory]
    [InlineData("the passport office sold 12345 stamps")]
    [InlineData("order 123456789 and invoice C12345678")]
    [InlineData("passport AB1234567890")]
    public void UsPassport_ShouldNotBeDetected(string text)
    {
        Detect(text, PiiEntities.UsPassport).Should().BeEmpty();
    }

    [Theory]
    [InlineData("licence AB12", "AB12")]
    [InlineData("license AB12", "AB12")]
    [InlineData("driver's license D1234567", "D1234567")]
    [InlineData("Drivers License: 12345678", "12345678")]
    [InlineData("driving licences A1234567", "A1234567")]
    [InlineData("DL 12345678", "12345678")]
    [InlineData("DL# 12345678", "12345678")]
    [InlineData("lic# 12345678", "12345678")]
    [InlineData("Lic. No. 12345678", "12345678")]
    [InlineData("CDL 12345678", "12345678")]
    [InlineData("learner's permit 12345678", "12345678")]
    [InlineData("driving permit 12345678", "12345678")]
    [InlineData("driverLicense: 12345678", "12345678")]
    public void UsDriverLicense_ShouldBeDetected_WithAWordThatNamesIt(string text, string expected)
    {
        Detect(text, PiiEntities.UsDriverLicense).Should().Equal(expected);
    }

    [Theory]
    [InlineData("account 12345678", "12345678")]
    [InlineData("Account number: 12345678", "12345678")]
    [InlineData("acct# 12345678", "12345678")]
    [InlineData("Acct. 123456789012", "123456789012")]
    [InlineData("bank 12345678", "12345678")]
    [InlineData("checking account 12345678", "12345678")]
    [InlineData("savings account no. 12345678", "12345678")]
    [InlineData("accounts: 12345678", "12345678")]
    [InlineData("bankAccount=12345678", "12345678")]
    public void UsBank_ShouldBeDetected_WithAWordThatNamesIt(string text, string expected)
    {
        Detect(text, PiiEntities.UsBankNumber).Should().Equal(expected);
    }

    [Theory]
    [InlineData("the bank has 1234567 customers")]              // seven digits
    [InlineData("account 123456789012345678")]                  // eighteen
    [InlineData("we shipped 12345678 units last year")]
    [InlineData("the river bank, 3 km on")]
    public void UsBank_ShouldNotBeDetected(string text)
    {
        Detect(text, PiiEntities.UsBankNumber).Should().BeEmpty();
    }

    [Fact]
    public void ContextWords_ShouldNotIncludeTheOnesRemovedAsTooGeneral()
    {
        static IReadOnlyList<string> Context(EntityRecognizer recognizer) => recognizer.Context!;

        Context(new UsPassportRecognizer()).Should().NotContain(["us", "united", "states", "travel", "document"]);
        Context(new UsDriverLicenseRecognizer()).Should().NotContain(["permit", "identification", "driving"]).And.Contain(["license", "licence"]);
        Context(new UsBankRecognizer()).Should().NotContain(["check", "save", "debit", "checking", "savings"]);
        Context(new UsItinRecognizer()).Should().NotContain(["individual", "payer", "tax"]);
        Context(new UsSsnRecognizer()).Should().NotContain("security");
        Context(new AbaRoutingRecognizer()).Should().NotContain("association");
        Context(new MedicalLicenseRecognizer()).Should().NotContain(["medical", "certificate"]);
        Context(new UsNpiRecognizer()).Should().NotContain("provider");
        Context(new PhoneRecognizer()).Should().NotContain("number");
        Context(new UrlRecognizer()).Should().NotContain("link");
    }

    // ---- CORE-5: typographic separators and digits in the generic and US identifiers ----

    [Theory]
    [InlineData("ssn 856\u201345\u20136789 ok", "<US_SSN>")]                                        // en dash
    [InlineData("ssn 856\u00A045\u00A06789 ok", "<US_SSN>")]                                        // no-break space
    [InlineData("ssn \uFF18\uFF15\uFF16-\uFF14\uFF15-\uFF16\uFF17\uFF18\uFF19 ok", "<US_SSN>")]     // fullwidth digits
    [InlineData("card 4111\u20131111\u20131111\u20131111 ok", "<CREDIT_CARD>")]
    [InlineData("card 4111\u00A01111\u00A01111\u00A01111 ok", "<CREDIT_CARD>")]
    [InlineData("iban DE89\u00A03704\u00A00044\u00A00532\u00A00130\u00A000 ok", "<IBAN_CODE>")]
    [InlineData("iban DE89\u20133704\u20130044\u20130532\u20130130\u201300 ok", "<IBAN_CODE>")]
    [InlineData("ip \uFF11\uFF19\uFF12.\uFF11\uFF16\uFF18.\uFF11.\uFF11 ok", "<IP_ADDRESS>")]
    [InlineData("itin 912\u201370\u20131234 ok", "<US_ITIN>")]
    [InlineData("aba 1221\u20130515\u20135 ok", "<ABA_ROUTING_NUMBER>")]
    [InlineData("mbi 1EG4\u2013TE5\u2013MK73 ok", "<US_MBI>")]
    [InlineData("mbi 1EG4\u00A0TE5\u00A0MK73 ok", "<US_MBI>")]
    [InlineData("npi \uFF11\uFF12\uFF13\uFF14\uFF15\uFF16\uFF17\uFF18\uFF19\uFF13 ok", "<US_NPI>")]
    [InlineData("npi 1234\u00A0567\u00A0893 ok", "<US_NPI>")]
    [InlineData("dea AB\u0661\u0662\u0663\u0664\u0665\u0666\u0663 ok", "<MEDICAL_LICENSE>")]         // Arabic-Indic digits
    [InlineData("mac 00\u20131A\u20132B\u20133C\u20134D\u20135E ok", "<MAC_ADDRESS>")]
    [InlineData("call +1\u00A0212\u2011555\u20110182 ok", "<PHONE_NUMBER>")]                        // non-breaking hyphen
    [InlineData("call (212)\u2009555\u20130182 ok", "<PHONE_NUMBER>")]                              // thin space
    [InlineData("passport \uFF11\uFF12\uFF13\uFF14\uFF15\uFF16\uFF17\uFF18\uFF19 ok", "<US_PASSPORT>")]
    [InlineData("account \u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668 ok", "<US_BANK_NUMBER>")]
    public void TypographicSeparatorsAndDigits_ShouldNotHideAnIdentifier(string text, string placeholder)
    {
        using var engine = new PiiEngine();
        var prefix = text[..(text.IndexOf(' ', StringComparison.Ordinal) + 1)];

        engine.Anonymize(text).Text.Should().Be($"{prefix}{placeholder} ok");
    }

    // ---- the patterns rewritten for these findings stay linear ----

    [Theory]
    [InlineData("00:1A:")]                  // an endless run of MAC-like groups
    [InlineData("00-1a-2b-3c-4d-5e-")]
    [InlineData("001a.")]
    [InlineData("bc1q")]
    [InlineData("1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf ")]
    [InlineData("3")]
    [InlineData("user.id ")]
    [InlineData("main.py:42 ")]
    [InlineData("a.b.id.")]
    [InlineData("1EG4-TE5-")]
    [InlineData("AB1234563 ")]
    [InlineData("122105155 ")]
    [InlineData("192.168.001.")]
    public void RewrittenPatterns_ShouldScaleLinearly(string unit)
    {
        using var engine = new PiiEngine();
        string Build(int length) => string.Concat(Enumerable.Repeat(unit, length / unit.Length));

        AssertScalesLinearly(length => engine.Analyze(Build(length)), 40_000);
    }

    // ---- helpers ----

    // best of three runs at n and at 2n; linear work gives a ratio near 2, quadratic near 4
    private static void AssertScalesLinearly(Action<int> run, int size)
    {
        static TimeSpan Best(Action<int> run, int size)
        {
            var best = TimeSpan.MaxValue;
            for (var i = 0; i < 3; i++)
            {
                var stopwatch = Stopwatch.StartNew();
                run(size);
                if (stopwatch.Elapsed < best)
                {
                    best = stopwatch.Elapsed;
                }
            }

            return best;
        }

        run(size / 10); // warm up

        // a linear scan measured on a busy machine can exceed the bound once, so only a ratio that
        // stays high over several attempts fails
        var (small, large) = (TimeSpan.Zero, TimeSpan.Zero);
        for (var attempt = 0; attempt < 4; attempt++)
        {
            small = Best(run, size);
            large = Best(run, size * 2);

            // too fast to measure a ratio reliably
            if (large <= TimeSpan.FromMilliseconds(40) || large / small < 3.2)
            {
                break;
            }
        }

        large.Should().BeLessThan(TimeSpan.FromSeconds(30));
        if (large > TimeSpan.FromMilliseconds(40))
        {
            (large / small).Should().BeLessThan(3.2, $"{size} characters took {small.TotalMilliseconds:0} ms and {size * 2} took {large.TotalMilliseconds:0} ms");
        }
    }

    // an IBAN for the given country and account part with correct ISO 7064 mod-97 check digits
    private static string WithIbanCheckDigits(string country, string account)
    {
        var compact = account.Replace(" ", "", StringComparison.Ordinal);
        var numeric = string.Concat((compact + country + "00").Select(c => char.IsAsciiDigit(c) ? c.ToString() : (c - 'A' + 10).ToString(CultureInfo.InvariantCulture)));
        var check = 98 - (int)(BigInteger.Parse(numeric, CultureInfo.InvariantCulture) % 97);
        return $"{country}{check:D2} {account}";
    }

    private static string EncodeBase58Check(byte[] payload)
    {
        const string alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        var checksum = SHA256.HashData(SHA256.HashData(payload))[..4];
        byte[] bytes = [.. payload, .. checksum];

        var number = new BigInteger(bytes, isUnsigned: true, isBigEndian: true);
        var digits = new Stack<char>();
        while (number > 0)
        {
            digits.Push(alphabet[(int)(number % 58)]);
            number /= 58;
        }

        return new string('1', bytes.TakeWhile(b => b == 0).Count()) + new string([.. digits]);
    }

    // BIP-173 reference encoder, written independently of the recognizer's decoder
    private static string EncodeSegwit(string prefix, int version, byte[] program, bool bech32m)
    {
        const string charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

        var data = new List<int> { version };
        var (accumulator, bits) = (0, 0);
        foreach (var b in program)
        {
            accumulator = (accumulator << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                data.Add((accumulator >> bits) & 31);
            }
        }

        if (bits > 0)
        {
            data.Add((accumulator << (5 - bits)) & 31);
        }

        List<int> values = [.. prefix.Select(c => c >> 5), 0, .. prefix.Select(c => c & 31), .. data, 0, 0, 0, 0, 0, 0];
        var polymod = Polymod(values) ^ (bech32m ? 0x2BC830A3u : 1u);
        var checksum = Enumerable.Range(0, 6).Select(i => (int)((polymod >> (5 * (5 - i))) & 31));

        return prefix + "1" + string.Concat(data.Concat(checksum).Select(v => charset[v]));

        static uint Polymod(IEnumerable<int> values)
        {
            uint[] generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3];
            uint checksum = 1;
            foreach (var value in values)
            {
                var top = checksum >> 25;
                checksum = ((checksum & 0x1FFFFFF) << 5) ^ (uint)value;
                for (var i = 0; i < 5; i++)
                {
                    if (((top >> i) & 1) != 0)
                    {
                        checksum ^= generator[i];
                    }
                }
            }

            return checksum;
        }
    }
}
