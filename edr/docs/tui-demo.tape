# README GIF: replay the trimmed Claude Code sample in the TUI.
# Needs vhs (charm.sh) and the sensor installed with the tui extra:
#   pip install -e 'edr[tui]'   then, from the repo root:   vhs edr/docs/tui-demo.tape

Output edr/docs/tui-demo.gif

Set Shell bash
Set FontSize 16
Set Width 1240
Set Height 470
Set Padding 16
Set Framerate 20
Set TypingSpeed 40ms
Set Theme { "name": "sentinel", "background": "#24272C", "foreground": "#C9CED6", "cursor": "#C9CED6", "selection": "#343A44", "black": "#24272C", "red": "#E0A33B", "green": "#7FB8C9", "yellow": "#E0A33B", "blue": "#7FB8C9", "magenta": "#C9CED6", "cyan": "#7FB8C9", "white": "#C9CED6", "brightBlack": "#6B7480", "brightRed": "#E0A33B", "brightGreen": "#7FB8C9", "brightYellow": "#E0A33B", "brightBlue": "#7FB8C9", "brightMagenta": "#C9CED6", "brightCyan": "#7FB8C9", "brightWhite": "#FFFFFF" }

Hide
Type "export PS1='$ '; clear"
Enter
Show

Type "sentinel-edr tui eval/edr/samples/claude-gif-sample.ndjson --speed 1.5"
Sleep 600ms
Enter
# The replay is about 13 s of recording time: about 9 s at 1.5x, plus loading.
Sleep 11s
# Hold the finished screen so the evidence can be read.
Sleep 4s
Type "q"
Sleep 300ms
