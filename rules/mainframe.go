package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

// RACF passwords are one to eight characters from A-Z, 0-9, @, # and $, and a real one is often a
// word with a digit, so these filters drop known placeholders rather than low entropy. A password
// phrase, or a password with any other character, is written in apostrophes, and one that reaches
// column 71 continues on the next statement, so its first part is reported.
const racfPlaceholder = `(?i)^(?:x+|\*+|y+|n+|pass|passw(?:or)?d?|pwd|secret|dummy|changeme|password|newpass(?:word)?|oldpass(?:word)?|&[A-Z0-9@#$]{1,8}\.?|(?:your[-_ ]?)?pass(?:word)?[-_ ]?phrase)$`

var _ = rulebuilder.Add(config.Rule{
	ID:          "jcl-racf-password",
	Description: "Identified a RACF password or password phrase in a JCL statement, exposing the z/OS user ID it signs on.",
	Confidence:  "medium",
	Regex:       `(?im)^//[^*\n][^\n]*?\bPASSWORD=\(?(?:([A-Z0-9@#$]{1,8})(?:[,)'\s]|$)|'((?:[^'\n]|'')+)(?:'|$))`,
	Keywords:    []string{"password="},
	FilterExpr:  "matchesAny(finding[\"secret\"], [`" + racfPlaceholder + "`])",
	Tests: []config.RuleTest{
		rulebuilder.Match("JOB card", `//PAYROLL  JOB (ACCT),'RUN',CLASS=A,MSGCLASS=X,USER=PAYADM,PASSWORD=K7QX2MPL`, "K7QX2MPL"),
		rulebuilder.Match("old password of a pair", `//NIGHTLY  JOB (ACCT),USER=BATCH01,PASSWORD=(Q9W8E7R6,Z1X2C3V4)`, "Q9W8E7R6"),
		rulebuilder.Match("EXEC PARM", `//STEP1    EXEC PGM=FTPXFER,PARM='USER=OPS,PASSWORD=M4INFR4M'`, "M4INFR4M"),
		rulebuilder.Match("lowercase", `//payroll  job (acct),user=payadm,password=k7qx2mpl`, "k7qx2mpl"),
		rulebuilder.Match("special character, so in apostrophes", `//         PASSWORD='p9[Kz'`, "p9[Kz"),
		rulebuilder.Match("password phrase", `//PJOB     JOB (ACCT),'RUN',USER=PAYUSR,PASSWORD='Blue Heron Rides 42'`, "Blue Heron Rides 42"),
		rulebuilder.Match("old password before a quoted new one", `//NJOB     JOB (ACCT),USER=AUSER,PASSWORD=(AUSER12,'Sm1th#x')`, "AUSER12"),
		rulebuilder.Match("phrase continued in column 16", "//             PASSWORD='Blue Heron Rides Over Wide Rivers At Dawn Whil\n//             e Stars Fade 42'", "Blue Heron Rides Over Wide Rivers At Dawn Whil"),
		rulebuilder.NoMatch("symbolic parameter", `//PAYROLL  JOB (ACCT),'RUN',CLASS=A,USER=&SYSUID,PASSWORD=&PW`),
		rulebuilder.NoMatch("placeholder", `//STEP0    JOB (ACCT),'RUN',PASSWORD=XXXXXXXX`),
		rulebuilder.NoMatch("JCL comment", `//* PASSWORD=K7QX2MPL mentioned in a comment line`),
		rulebuilder.NoMatch("not a JCL statement", `PASSWORD=K7QX2MPL`),
		rulebuilder.NoMatch("placeholder in PARM", `//STEP2    EXEC PGM=IEBGENER,PARM='PASSWORD=PASSWORD'`),
		rulebuilder.NoMatch("symbolic parameter in apostrophes", `//SYMJOB   JOB (ACCT),'RUN',USER=&SYSUID,PASSWORD='&PW'`),
		rulebuilder.NoMatch("placeholder phrase", `//PJOB     JOB (ACCT),'RUN',PASSWORD='your password phrase'`),
		rulebuilder.NoMatch("JCL comment with a phrase", `//* PASSWORD='Blue Heron Rides 42' mentioned in a comment line`),
	},
})

// A JOB card changes a password with PASSWORD=(old,new). jcl-racf-password reports the old one;
// this reports the new one, so each has its own finding and fingerprint. An old phrase of up to 100
// characters can continue onto two more statements before the new value.
var _ = rulebuilder.Add(config.Rule{
	ID:          "jcl-racf-new-password",
	Description: "Identified a new RACF password or password phrase set in a JCL statement, exposing the z/OS user ID it signs on.",
	Confidence:  "medium",
	Regex:       `(?im)^//[^*\n][^\n]*?\bPASSWORD=\((?:[A-Z0-9@#$]{1,8}|'(?:[^'\n]|'')*(?:\n// +(?:[^'\n]|'')*){0,2}'),(?:([A-Z0-9@#$]{1,8})\)|'((?:[^'\n]|'')+)(?:'\)|$))`,
	Keywords:    []string{"password="},
	FilterExpr:  "matchesAny(finding[\"secret\"], [`" + racfPlaceholder + "`])",
	Tests: []config.RuleTest{
		rulebuilder.Match("new password", `//NIGHTLY  JOB (ACCT),USER=BATCH01,PASSWORD=(Q9W8E7R6,Z1X2C3V4)`, "Z1X2C3V4"),
		rulebuilder.Match("lowercase", `//nightly  job (acct),user=batch01,password=(q9w8e7r6,z1x2c3v4),class=a`, "z1x2c3v4"),
		rulebuilder.Match("new value in apostrophes", `//NJOB     JOB (ACCT),USER=AUSER,PASSWORD=(AUSER12,'Sm1th#x')`, "Sm1th#x"),
		rulebuilder.Match("phrases", `//PJOB     JOB (ACCT),USER=PAYUSR,PASSWORD=('Blue Heron Rides 42','Grey Owl Flies 17')`, "Grey Owl Flies 17"),
		rulebuilder.Match("new phrase continued in column 16", "//NJOB     JOB (ACCT),USER=AUSER,PASSWORD=('Blue Heron 42','Grey Owl Fl\n//             ies Over Fields 17')", "Grey Owl Fl"),
		rulebuilder.Match("old phrase continued, new plain", "//NJOB     JOB (ACCT),USER=AUSER,PASSWORD=('Blue Heron Rides Over Wide Rivers At Dawn Whil\n//             e Stars Fade 42',Q9W8E7R6)", "Q9W8E7R6"),
		rulebuilder.Match("old phrase continued, new phrase", "//NJOB     JOB (ACCT),USER=AUSER,PASSWORD=('Blue Heron Rides Over Wide Rivers At Dawn Whil\n//             e Stars Fade 42','Grey Owl Flies 17')", "Grey Owl Flies 17"),
		rulebuilder.Match("old phrase continued twice", "//NJOB     JOB (ACCT),USER=AUSER,PASSWORD=('Blue\n//             Heron Rides Over Wide Rivers At Dawn While Stars Fade Away Over\n//             The Hills 42',Q9W8E7R6)", "Q9W8E7R6"),
		rulebuilder.NoMatch("no new password", `//PAYROLL  JOB (ACCT),USER=PAYADM,PASSWORD=K7QX2MPL`),
		rulebuilder.NoMatch("symbolic parameters", `//NIGHTLY  JOB (ACCT),USER=BATCH01,PASSWORD=(&OLD,&NEW)`),
		rulebuilder.NoMatch("symbolic parameter in apostrophes", `//NIGHTLY  JOB (ACCT),USER=BATCH01,PASSWORD=(Q9W8E7R6,'&NEWPW')`),
		rulebuilder.NoMatch("placeholder", `//NIGHTLY  JOB (ACCT),USER=BATCH01,PASSWORD=(Q9W8E7R6,XXXXXXXX)`),
		rulebuilder.NoMatch("JCL comment", `//* PASSWORD=(Q9W8E7R6,Z1X2C3V4) mentioned in a comment line`),
		rulebuilder.NoMatch("unterminated old phrase before other statements", "//NJOB     JOB (ACCT),PASSWORD=('abc\n//STEP1    EXEC PGM=X\n//* note\n//   x',Q9W8E7R6)"),
	},
})

func cobolTest(name, path, input string, secrets ...string) config.RuleTest {
	expect := []config.ExpectedFinding{}
	for _, secret := range secrets {
		expect = append(expect, config.ExpectedFinding{Secret: secret})
	}
	return config.RuleTest{Name: name, Input: input, Attributes: map[string]string{"path": path}, Expect: expect}
}

var _ = rulebuilder.Add(config.Rule{
	ID:          "cobol-value-credential",
	Description: "Identified a COBOL data item named for a credential with a literal VALUE, embedding the credential in the program.",
	Confidence:  "medium",
	// Column 7 holds the indicator: '*' or '/' makes the line a comment, and 'D' a debugging
	// line, which is still source. Levels 01-49 and 77 hold data; a level-88 condition name does
	// not. TOKEN alone in a COBOL name is usually a parser or SQL token, so only credential
	// tokens count. A literal may be hexadecimal, national, DBCS, null-terminated or UTF-8, and
	// one that runs to the end of its line continues on the next, so its first part is reported.
	// A hexadecimal value under four bytes is a flag, and one byte repeated is a fill.
	Regex:    `(?im)^(?:(?:[^*\n]{0,6}|[^*\n]{6}[^*/\n])\s*\b|[^*\n]{6}[Dd])(?:0?[1-9]|[1-4][0-9]|77)\s+[A-Z0-9-]*(?:PASSWORD|PASSWD|PASSWRD|PSWD|PWD|SECRET|APIKEY|API-KEY|ACCESS-KEY|(?:API|ACCESS|AUTH|BEARER|OAUTH|REFRESH)-?TOKEN)[A-Z0-9-]*\b[^.]*?\bVALUES?\s+(?:IS\s+|ARE\s+)?(?:NX|UX|[XNGZU])?(?:'([^'\n]{1,})(?:'|$)|"([^"\n]{1,})(?:"|$))`,
	Path:     `(?i)\.(?:cbl|cob|cobol|cpy|copy|sqb|pco|ccp)$`,
	Keywords: []string{"password", "passwd", "passwrd", "pswd", "pwd", "secret", "apikey", "api-key", "access-key", "token"},
	// A hex literal under four bytes is a flag, filtered by its length. A longer one whose
	// bytes are all the same, such as 40 or 00 spaces or C1 or AB repeated, is a fill: the
	// first clause recognizes the hex literal, and the second checks finding["secret"] (the
	// bare hex) is an even run of one repeated byte. A backreference would say this in one
	// regex, but the filter engine parses with Go syntax, which has none.
	FilterExpr: "matchesAny(finding[\"secret\"], [`" +
		`(?i)^(?:x+|\*+|\s+|y|n|yes|no|true|false|on|off|[01]|pass(?:word)?|secret|dummy|changeme|password:?|enter.*|invalid.*|wrong.*|.*\S\s+\S.*)$` +
		"`]) || matchesAny(finding[\"match\"], [`" +
		`(?i)VALUES?\s+(?:IS\s+|ARE\s+)?(?:NX|UX|X)['"][0-9A-F]{1,7}['"]` +
		"`]) || (matchesAny(finding[\"match\"], [`" +
		`(?i)VALUES?\s+(?:IS\s+|ARE\s+)?(?:NX|UX|X)['"][0-9A-F]+['"]` +
		"`]) && (let s = finding[\"secret\"]; len(s) % 2 == 0 && len(s) >= 2 && " +
		"all(filter(0..len(s)-1, # % 2 == 0), s[#:#+2] == s[0:2])))",
	Tests: []config.RuleTest{
		cobolTest("password", "login.cbl", `       01 WS-DB-PASSWORD      PIC X(16) VALUE 'Tr0ub4dor3xQz9'.`, "Tr0ub4dor3xQz9"),
		cobolTest("API token in quotes", "api.cob", `       01 WS-API-TOKEN        PIC X(20) VALUE "ghx8Kq2LmPz7Rt4Vw9Ys".`, "ghx8Kq2LmPz7Rt4Vw9Ys"),
		cobolTest("VALUE IS in a copybook", "FTPPARM.CPY", `           05  FTP-PASSWD     PIC X(08) VALUE IS 'M4INFR4M'.`, "M4INFR4M"),
		cobolTest("auth token", "auth.cpy", `           05  WS-AUTH-TOKEN  PIC X(20) VALUE 'q8Lm2Zp7Rt4Vw9YsKx3N'.`, "q8Lm2Zp7Rt4Vw9YsKx3N"),
		cobolTest("VALUE on the next line", "multi.cbl", "       01 WS-DB-PASSWORD      PIC X(16)\n           VALUE 'Tr0ub4dor3xQz9'.", "Tr0ub4dor3xQz9"),
		cobolTest("hexadecimal literal", "hex.cpy", `           05  WS-API-KEY     PIC X(8)  VALUE X'D7C1E2E2E6D6D9C4'.`, "D7C1E2E2E6D6D9C4"),
		cobolTest("continued literal", "cont.cpy", "           05  WS-ACCESS-TOKEN PIC X(64) VALUE 'r7Kp2Lx9Qm4Tz8Wn3Vb6Y\n      -    'c1Hd5Jf0Gs2Ne7Ua4Mi9OkPl3Rq8StVw5Xy0Za2Bc4D'.", "r7Kp2Lx9Qm4Tz8Wn3Vb6Y"),
		cobolTest("debugging line", "debug.cbl", `      D01  WS-DEBUG-PASSWORD   PIC X(8)  VALUE 'Dbg7Pw9Q'.`, "Dbg7Pw9Q"),
		cobolTest("UTF-8 literal", "utf8.cbl", `       01  WS-API-TOKEN        PIC U(8)  VALUE U'q8Lm2Zp7'.`, "q8Lm2Zp7"),
		cobolTest("figurative constant", "a.cbl", `       01 WS-DB-PASSWORD      PIC X(16) VALUE SPACES.`),
		cobolTest("prompt text", "b.cbl", `       01 WS-PASSWORD-PROMPT  PIC X(20) VALUE 'Enter password:'.`),
		cobolTest("mask", "c.cbl", `       01 WS-PASSWORD-MASK    PIC X(8)  VALUE '********'.`),
		cobolTest("comment line", "d.cbl", `      *01 WS-OLD-PASSWORD     PIC X(16) VALUE 'Tr0ub4dor3xQz9'.`),
		cobolTest("not COBOL source", "login.txt", `       01 WS-DB-PASSWORD      PIC X(16) VALUE 'Tr0ub4dor3xQz9'.`),
		cobolTest("not a credential name", "e.cbl", `       01 WS-CUSTOMER-NAME    PIC X(16) VALUE 'Tr0ub4dor3xQz9'.`),
		cobolTest("condition name", "f.cbl", `           88 PASSWORD-OK               VALUE 'Y'.`),
		cobolTest("condition name for a token", "g.cbl", `              88 TOKEN-IS-CICS-RESERVED VALUE 'ABCODE'.`),
		cobolTest("free-format condition name", "h.cbl", `     88 TOKEN-KEY VALUE '1'.`),
		cobolTest("flag value", "i.cbl", `       01 WS-PASSWORD-STATE   PIC X     VALUE 'N'.`),
		cobolTest("parser token", "j.cbl", `           05 WS-TOKEN        PIC X(30) VALUE 'UNKNOWN'.`),
		cobolTest("SQLSTATE", "k.cbl", `       77 SQL-SYNTAX-TOKEN-MISSING PIC X(5) VALUE '37501'.`),
		cobolTest("message text", "m.cbl", "       01 WS-PASSWORD-ERROR   PIC X(40)\n           VALUE \"Password must be 8-12 characters\"."),
		cobolTest("entry ends before the VALUE", "l.cbl", "       01 WS-PASSWORD-AREA.\n           05 WS-NAME PIC X(8) VALUE 'Tr0ub4do'."),
		cobolTest("comment line, new page", "n.cbl", `      / 01 WS-OLD-PASSWORD     PIC X(16) VALUE 'Tr0ub4dor3xQz9'.`),
		cobolTest("EBCDIC spaces", "o.cbl", `       01 WS-PASSWORD-INIT    PIC X(8)  VALUE X'4040404040404040'.`),
		cobolTest("zero fill", "p.cbl", `       01 WS-SECRET-NULLS     PIC X(8)  VALUE X'0000000000000000'.`),
		cobolTest("one-byte flag", "r.cbl", `       01 WS-PASSWORD-FLAG    PIC X     VALUE X'01'.`),
		cobolTest("two bytes", "s.cbl", `       01 WS-PASSWORD-CHARS   PIC X(2)  VALUE X'C1C2'.`),
		cobolTest("repeated byte fill", "t.cbl", `       01 WS-DB-PASSWORD      PIC X(4)  VALUE X'ABABABAB'.`),
		cobolTest("EBCDIC A fill", "u.cbl", `       01 WS-API-KEY          PIC X(4)  VALUE X'C1C1C1C1'.`),
		cobolTest("EBCDIC zero fill", "v.cbl", `       01 WS-SECRET-ZEROS    PIC X(4)  VALUE X'F0F0F0F0'.`),
		cobolTest("repeated multibyte pattern, not a fill", "w.cbl", `           05  WS-API-KEY     PIC X(4)  VALUE X'AB12AB12'.`, "AB12AB12"),
		cobolTest("odd-length hex, not a fill", "x.cbl", `           05  WS-API-KEY     PIC X(5)  VALUE X'C1C1C1C1C'.`, "C1C1C1C1C"),
		cobolTest("continued message", "q.cbl", "       01 WS-PASSWORD-HELP    PIC X(80) VALUE 'Your password must be eig\n      -    'ht characters long and contain a digit'."),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "embedded-sql-connect-password",
	Description: "Identified an embedded SQL CONNECT with a literal password, exposing the database user it signs on.",
	Confidence:  "medium",
	Regex:       `(?is)\bCONNECT\s+(?:TO\s+\S+\s+)?(?:USER\s+(?:'[^']*'|"[^"]*"|:?[A-Z0-9-]+)\s+USING|(?:(?:'[^']*'|"[^"]*"|:?[A-Z0-9-]+)\s+)?IDENTIFIED\s+BY)\s+(?:'([^'\n]{3,})'|"([^"\n]{3,})")`,
	Keywords:    []string{"connect"},
	FilterExpr: "matchesAny(finding[\"secret\"], [`" +
		`(?i)^(?:x+|\*+|pass(?:word)?|pwd|secret|dummy|changeme|your[-_ ]?password|<[^>]*>)$` +
		"`])",
	Tests: []config.RuleTest{
		rulebuilder.Match("USER ... USING", `           EXEC SQL CONNECT TO SAMPLE USER 'DB2ADM' USING 'Pa55w0rdZ9q' END-EXEC.`, "Pa55w0rdZ9q"),
		rulebuilder.Match("host variable user", `           EXEC SQL CONNECT TO :DBNAME USER :WS-USER USING 'Pa55w0rdZ9q' END-EXEC.`, "Pa55w0rdZ9q"),
		rulebuilder.Match("IDENTIFIED BY", `           EXEC SQL CONNECT 'SCOTT' IDENTIFIED BY 'T1ger7Q2' END-EXEC.`, "T1ger7Q2"),
		rulebuilder.Match("IDENTIFIED BY in quotes", `           EXEC SQL CONNECT :USERNAME IDENTIFIED BY "T1ger7Q2" END-EXEC.`, "T1ger7Q2"),
		rulebuilder.NoMatch("host variables", `           EXEC SQL CONNECT TO SAMPLE USER :WS-USER USING :WS-DB-PASSWORD END-EXEC.`),
		rulebuilder.NoMatch("placeholder", `           EXEC SQL CONNECT TO 'database' USER 'user' USING 'password' END-EXEC.`),
		rulebuilder.NoMatch("host variable password", `           EXEC SQL CONNECT :USERNAME IDENTIFIED BY :PASSWD END-EXEC.`),
		rulebuilder.NoMatch("no credentials", `           EXEC SQL CONNECT TO SAMPLE END-EXEC.`),
	},
})
