# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command. The width fits all but one of
# MB-11's evidence lines; wider would shrink the text too much at 800 px.
Set Width 1440
Set Height 960
Require go
Require curl

# Build and start the demo targets out of sight. The marker is split with
# quotes so it only appears in the command's output, never in the typed line.
Hide
Type `source demo/setup.sh && echo "SETUP""_OK"`
Enter
Wait+Screen@300s /SETUP_OK/
Type "clear"
Enter
Sleep 300ms
Show

# The MCP and resource server cases, one line each: role, spec level, attack.
# All 43 do not fit on the screen.
Type `mustbreak list --role rs | grep "^MB"`
Sleep 400ms
Enter
Wait
Sleep 5s
Hide
Type "clear"
Enter
Sleep 300ms
Show

# demo/target with its refusals switched off: the three PKCE and
# redirect_uri cases fail, with the requests that got through.
Type "mustbreak as --profile broken.yaml --case MB-09,MB-10,MB-11"
Sleep 400ms
Enter
Wait
Sleep 6s
Hide
Type "clear"
Enter
Sleep 300ms
Show

# The same AS with the refusals in place.
Type "mustbreak as --profile fixed.yaml --case MB-09,MB-10,MB-11"
Sleep 400ms
Enter
Wait
Sleep 3s
Hide
Type "clear"
Enter
Sleep 300ms
Show

# Another role: an AuthZEN PDP that evaluates incomplete requests, then one
# that answers them with 400.
Type "mustbreak pdp --url http://127.0.0.1:19411"
Sleep 400ms
Enter
Wait
Sleep 4s
Type "mustbreak pdp --url http://127.0.0.1:19412"
Sleep 400ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
Sleep 500ms
