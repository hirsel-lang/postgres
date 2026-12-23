# Third-party notices

The scripted peer uses the published SCRAM test vector from
[RFC 7677](https://www.rfc-editor.org/rfc/rfc7677#section-3).
The test derives the proof and verifier for PostgreSQL's empty SCRAM name
using the algorithm in [RFC 5802](https://www.rfc-editor.org/rfc/rfc5802#section-3).

PostgreSQL 17 §§53.7–8, ErrorResponse. The fragmented startup fixtures cover reordered localized severity, an unknown field, object names, and both sides of the client position bound. Protocol facts only.

The live laws adapt type values, the deferred-constraint case and the savepoint,
notice, notification and cancellation cases from
[rust-postgres](https://github.com/rust-postgres/rust-postgres) at
`fba8a4ba40e3bda6cdee5b821c7ebc4e4e5e5d33`, `tokio-postgres/tests/test`.
They are used under the MIT licence:

> The MIT License (MIT)
>
> Copyright (c) 2016 Steven Fackler
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

`skip_locked_in_two_sessions` and `a_waiting_session_gets_the_released_job` in the
live laws adapt the schedules and expected rows of `skip-locked`, `skip-locked-2`
and `skip-locked-3` from [PostgreSQL](https://github.com/postgres/postgres) at
`f78870c49a185fb1ed23036d270aa0de63941270`, `src/test/isolation`. `skip-locked-4`
is left out: it tests the server's row recheck and nothing a client does. They
are used under the PostgreSQL licence:

> PostgreSQL Database Management System
> (also known as Postgres, formerly known as Postgres95)
>
> Portions Copyright (c) 1996-2026, PostgreSQL Global Development Group
>
> Portions Copyright (c) 1994, The Regents of the University of California
>
> Permission to use, copy, modify, and distribute this software and its
> documentation for any purpose, without fee, and without a written agreement
> is hereby granted, provided that the above copyright notice and this
> paragraph and the following two paragraphs appear in all copies.
>
> IN NO EVENT SHALL THE UNIVERSITY OF CALIFORNIA BE LIABLE TO ANY PARTY FOR
> DIRECT, INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES, INCLUDING
> LOST PROFITS, ARISING OUT OF THE USE OF THIS SOFTWARE AND ITS
> DOCUMENTATION, EVEN IF THE UNIVERSITY OF CALIFORNIA HAS BEEN ADVISED OF THE
> POSSIBILITY OF SUCH DAMAGE.
>
> THE UNIVERSITY OF CALIFORNIA SPECIFICALLY DISCLAIMS ANY WARRANTIES,
> INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
> AND FITNESS FOR A PARTICULAR PURPOSE.  THE SOFTWARE PROVIDED HEREUNDER IS
> ON AN "AS IS" BASIS, AND THE UNIVERSITY OF CALIFORNIA HAS NO OBLIGATIONS TO
> PROVIDE MAINTENANCE, SUPPORT, UPDATES, ENHANCEMENTS, OR MODIFICATIONS.
