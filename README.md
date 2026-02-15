# DNS-over-TLS Trace Collector

Just some scripts I used to collect DNS-over-TLS packet data intended for my research project.

The environment this was built for was Ubuntu 20.04 LTS, and with some modifications, it can run in Windows 11 Pre, which supports DNS-over-TLS.

I used these scripts and the associated data for finding vulnerabilities in DNS-over-TLS traces for my network security class.


I wrote my findings in this research paper:
https://drive.google.com/file/d/116PcSPhfUyjxxSqXw69ri5PtxXZYug8G/view

TLDR is that recursive resolvers like Quad9 and Cloudflare do not follow the EDNS(0) standards, meaning that your data can be accurately fingerprinted to a website despite it being encrypted.
