from pathlib import Path
import json 
import os 
def write_to_capture_folder(list_of_dicts_to_write, capture_folder_name, website_name):
	filename = f"./{capture_folder_name}/{website_name}.json"
	try:
		json_file = open(filename, "x")
		json_file.close()
		json_file = open(filename, "w")
		json_file.write("[]")
		json_file.close()
	except FileExistsError:
		pass
	json_file = open(filename, "r")
	data = json.load(json_file)
	json_file.close()
	for dict_to_write in list_of_dicts_to_write:
		data.append(dict_to_write)
	json_file = open(filename, "w")
	json.dump(data, json_file)
	json_file.close()

def combine_json_list_entries(json_file_1, json_file_2):
	json_file_1 = open(json_file_1, "r")
	json_file_2 = open(json_file_2, "r")
	data_1 = json.load(json_file_1)
	data_2 = json.load(json_file_2)
	json_file_1.close()
	json_file_2.close()
	return data_1 + data_2
	

if __name__ == "__main__":
	website_list = "short_list_1500.txt"
	dataset_folder_1 = "test_folder_1"
	dataset_folder_2 = "test_folder_2"
	output_folder = "output_folder"
	
	try:
		os.mkdir(output_folder)
	except (FileExistsError):
		proceed_with_capture = input(f"The '{output_folder}' folder already exists. Do you wish to proceed collecting data (This will append to the existing dataset)? [Y/n]").strip().lower()
		if proceed_with_capture != "y":
			print("Exiting.")
			exit()
	
	file_websites = open(website_list, "r+")
	websites = file_websites.readlines()
	for website in websites:
		website = website.strip()
		json_file_1 = f"./{dataset_folder_1}/{website}.json"
		json_file_2 = f"./{dataset_folder_2}/{website}.json"
		does_json_file_1_exist = Path(json_file_1).is_file()
		does_json_file_2_exist = Path(json_file_2).is_file()
		if (does_json_file_1_exist and not does_json_file_2_exist) or (does_json_file_2_exist and not does_json_file_1_exist):
			valid_json_file = json_file_1 if does_json_file_1_exist else json_file_2
			json_file = open(valid_json_file, "r")
			data = json.load(json_file)
			json_file.close()
			write_to_capture_folder(data, output_folder, website)
		elif (does_json_file_1_exist and does_json_file_2_exist):
			write_to_capture_folder(combine_json_list_entries(json_file_1, json_file_2), output_folder, website)
		else:
			continue
