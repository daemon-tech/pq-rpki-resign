#!/bin/sh
set -eu
cd /data
pandoc pq-rpki-resign.md \
  -o pq-rpki-resign.pdf \
  --pdf-engine=pdflatex \
  --include-in-header=header.tex \
  --number-sections \
  --variable=documentclass:article \
  --variable=fontsize:11pt \
  --variable=colorlinks:true \
  --variable=linkcolor:black \
  --variable=urlcolor:black \
  --variable=citecolor:black
echo "BUILD OK"
