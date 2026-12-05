# The README demo. Render with demo/render.sh (vhs v0.12.1); the theme and
# shared settings come from demo/style/. Set lines go first: vhs ignores a
# Set that comes after any other command. The width fits all but one of
# MB-11's evidence lines; wider would shrink the text too much at 800 px.
Set Width 1440
Set Height 760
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

# Two authorization server cases and the spec text each one enforces.
Type `mustbreak list | grep -A1 -E "^MB-(10|11) "`
Sleep 400ms
Enter
Wait
Sleep 2s

# demo/target with its refusals switched off: both cases fail, with the
# requests that got through.
Type "mustbreak as --profile broken.yaml --case MB-10,MB-11"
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
Type "mustbreak as --profile fixed.yaml --case MB-10,MB-11"
Sleep 400ms
Enter
Wait
Sleep 4s

Hide
Type "demo_cleanup"
Enter
Sleep 500ms
