# What to look for in each language

Read only the parts you need. Names in the left column are worth searching for.

## PHP, Laravel, WordPress
| Look for | Safe way |
|---|---|
| `DB::raw`, `whereRaw`, string-built SQL | Bindings; fixed list for column names |
| `{!! !!}`, `echo $_GET` | `{{ }}`, `htmlspecialchars` |
| `unserialize`, `include $x`, `eval` | JSON; fixed list of files |
| `==` with secrets or hashes | `hash_equals`, `password_verify` |
| `$guarded = []` with `$request->all()` | `validated()` and a field list |
| `Redirect::back()` on public forms | A fixed page |
| `$proxies = '*'` | Your real proxies |
| WordPress: query, form or AJAX action | `$wpdb->prepare`, nonce **and** `current_user_can` |

## JavaScript, TypeScript, Node, React, Next.js, Vue
| Look for | Safe way |
|---|---|
| Template strings in SQL, `$where` or raw objects in MongoDB | Placeholders; check that input is a string |
| `exec` | `execFile` with a list |
| `innerHTML`, `dangerouslySetInnerHTML`, `v-html` | Text output, or DOMPurify |
| `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` | Public values only |
| Next.js server actions and API routes | Check login and permission inside each one |
| Merging request bodies into objects | Schema validation; block `__proto__` |
| `jwt.decode` | `jwt.verify` with a fixed algorithm |

## Python, Django, Flask, FastAPI
| Look for | Safe way |
|---|---|
| f-strings in `execute`, `.raw()`, `.extra()` | Parameters |
| `shell=True`, `os.system` | A list of arguments |
| `pickle`, `yaml.load` | JSON, `yaml.safe_load` |
| `render_template_string`, `mark_safe` with input | Normal templates |
| `DEBUG = True`, `ALLOWED_HOSTS = ['*']` | Off; real hosts |
| `random` for tokens | `secrets` |

## Java, Kotlin, Spring
| Look for | Safe way |
|---|---|
| String-built JDBC or JPQL | `PreparedStatement`, named parameters |
| `ObjectInputStream`, Jackson default typing | JSON with fixed classes |
| XML parsers with default settings | Switch off DTDs and external entities |
| `permitAll`, `csrf().disable()`, open Actuator | Deny by default; explain each exception |
| SpEL or OGNL built from input | Never |

## C#, ASP.NET
| Look for | Safe way |
|---|---|
| `FromSqlRaw`, `SqlCommand` with joined text | `FromSqlInterpolated`, parameters |
| `BinaryFormatter`, `TypeNameHandling` | `System.Text.Json` |
| `Html.Raw` | Razor's own encoding |
| `[AllowAnonymous]`, missing `[Authorize]` | A fallback policy that needs login |
| Binding straight to an entity | A separate input class |

## Go
| Look for | Safe way |
|---|---|
| `fmt.Sprintf` in SQL | Placeholders |
| `exec.Command("sh", "-c", x)` | Run the program directly |
| `text/template` for HTML, `template.HTML` | `html/template` |
| `InsecureSkipVerify`, `math/rand` for tokens | Checks on; `crypto/rand` |
| Ignored errors in access checks | Refuse on any error |
| Shared maps in goroutines | A lock; test with `-race` |

## Ruby, Rails
| Look for | Safe way |
|---|---|
| `where("x = #{params[:x]}")` | `where(x: ...)` |
| `html_safe`, `raw` | Default escaping |
| `permit!` | Named fields |
| `Marshal.load`, `YAML.unsafe_load`, `send(params[..])` | JSON; fixed list |

## Rust
| Look for | Safe way |
|---|---|
| `unsafe` | Smallest block, with the reason written down |
| `format!` in SQL | `bind` |
| `unwrap` on outside input | Handle the error; a panic can stop the service |
| Integer casts with `as` | `try_from`, checked maths |

## C, C++
| Look for | Safe way |
|---|---|
| `strcpy`, `sprintf`, `gets` | Versions with a length |
| Size maths before `malloc` or `memcpy` | Check for overflow first |
| `printf(input)` | `printf("%s", input)` |
| Use after free, raw owning pointers | Smart pointers; test with ASan and UBSan |

## Swift, Kotlin, Flutter, React Native
| Look for | Safe way |
|---|---|
| Any secret in the app | Move it to the server; anyone can unpack an app |
| Tokens in `UserDefaults`, `SharedPreferences`, AsyncStorage | Keychain, Keystore |
| Exported Android components, deep links | Check the caller and every parameter |
| WebView with a JavaScript bridge | Own pages only |
| Turned-off certificate checks | Never, also not for testing builds that ship |

## SQL, Bash, PowerShell
| Look for | Safe way |
|---|---|
| `EXEC` with joined text in procedures | `sp_executesql`, bound values |
| App user with full database rights | Only the rights it needs |
| Unquoted `$var`, `eval`, `Invoke-Expression` | Quotes; no eval |
| `curl ... \| sh` | Download, check, then run |

## Docker, Kubernetes, Terraform, CI
| Look for | Safe way |
|---|---|
| Root user, `latest`, secrets in `ENV` or `ARG` | Own user, pinned image, build secrets |
| `privileged`, `hostPath`, `hostNetwork` | Remove |
| `0.0.0.0/0`, public buckets, `*` rights | Named sources and rights |
| `pull_request_target` with checkout of the change | `pull_request` |
| `${{ github.event... }}` inside `run:` | Pass it through `env:` |
