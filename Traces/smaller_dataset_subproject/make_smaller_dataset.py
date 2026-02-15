import linecache
import requests
import time

input_file = open("short_list_1500.txt", "r")
websites = input_file.readlines()
output_file = open("short_list_300.txt", "a")

max_per_cat = 100



top_index = 0
middle_index = 500
bottom_index = 1000

repeat_corr = 0

added_websites = []
for idx, website in enumerate(websites):
	tpi = top_index + repeat_corr
	mdi = middle_index + repeat_corr
	bdi = bottom_index + repeat_corr
	if idx >= tpi and idx < tpi + max_per_cat \
	or idx >= mdi and idx < mdi + max_per_cat \
	or idx >= bdi and idx < bdi + max_per_cat:
		website_components = website.strip().split(".")
		website_name = website_components[0]
		if website_name not in added_websites:
			added_websites.append(website_name)
			output_file.write(website)
		else:
			repeat_corr += 1
				
		
	
