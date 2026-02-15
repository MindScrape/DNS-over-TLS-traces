import os
import sys
import time
import json
import multiprocessing
import concurrent.futures
from pyparsing import empty
import pyshark
import urllib3
from outcome import capture
from selenium import webdriver
from webdriver_manager.chrome import ChromeDriverManager
from selenium.webdriver.common.action_chains import ActionChains
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import Select
from selenium.common.exceptions import WebDriverException
from selenium.common.exceptions import TimeoutException


def expand_root_element(browser, element):
    return browser.execute_script("return arguments[0].shadowRoot", element)

def init_browser():
    browser = webdriver.Chrome(executable_path=ChromeDriverManager().install())
    browser.get('chrome://settings/clearBrowserData')
    time.sleep(1)

    root_1 = browser.find_element(By.TAG_NAME, "settings-ui")
    shadow_root_1 = expand_root_element(browser, root_1)
    root_2 = shadow_root_1.find_element(By.ID, "main")
    shadow_root_2 = expand_root_element(browser, root_2)
    root_3 = shadow_root_2.find_element(By.CLASS_NAME, "cr-centered-card-container")
    shadow_root_3 = expand_root_element(browser, root_3)
    root_4 = shadow_root_3.find_element(By.CSS_SELECTOR, "settings-privacy-page")
    shadow_root_4 = expand_root_element(browser, root_4)
    root_5 = shadow_root_4.find_element(By.CSS_SELECTOR, "settings-clear-browsing-data-dialog")
    shadow_root_5 = expand_root_element(browser, root_5)

    root_7 = shadow_root_5.find_element(By.ID, "clearFromBasic")
    shadow_root_7 = expand_root_element(browser, root_7)

    # shadow_root_5.find_element(By.ID, "clearBrowsingDataConfirm").click()

    # root_8 = shadow_root_5.find_element(By.CSS_SELECTOR, "cr-tabs")
    # shadow_root_8 = expand_root_element(browser, root_8)

    # Change the duration to "All time"
    Select(shadow_root_7.find_element(By.ID, "dropdownMenu")).select_by_value("4")
    
    # # Switch over to Advanced Mode
    # action = ActionChains(browser)
    # elem = shadow_root_8.find_element(By.XPATH, '//*[@tabindex="0"]')
    # action.click(on_element=elem).perform()

    # Click clear
    shadow_root_5.find_element(By.ID, "clearBrowsingDataConfirm").click()

    os.system("sudo resolvectl flush-caches")
    return browser
    

class Capture:
    def __init__(self, live_capture: pyshark.LiveCapture = None, file_capture: pyshark.FileCapture = None):
        if live_capture != None and file_capture != None:
            raise Exception("A Capture can only have either a LiveCapture or FileCapture. This Capture was passed in both") 
        if live_capture == None and file_capture == None:
            raise Exception("A Capture needs to have either a live_capture or a file_capture")
        self.trace = live_capture if (live_capture) else file_capture
    
    def __len__(self) -> int:
        return len(self.trace)

    def analyze_src_and_dest(self, program_guesses_dns_port = True, dns_port="853"):
        possible_ports = self.rank_popular_incoming_ports()
        src_and_dest = {}

        possible_src_ports = {}
        for port in possible_ports:
            if len(port) > len(dns_port):
                possible_src_ports[port] = possible_ports[port]
        if len(possible_src_ports) == 0:
            raise Exception(f"Program is finding src port. Expected a port length greater than {len(dns_port)} but found none.")
        src_and_dest["src"] = max(possible_src_ports, key=possible_src_ports.get)

        if not program_guesses_dns_port:
            src_and_dest["dst"] = dns_port
            return src_and_dest

        possible_dest_ports = {}
        for port in possible_ports:
            if len(port) == len(dns_port):
                possible_dest_ports[port] = possible_ports[port]
        if len(possible_dest_ports) == 0:
            raise Exception(f"Program is guessing a port. Expected a port of length {len(dns_port)} but found none.")

        src_and_dest["dst"] = dns_port if (dns_port in possible_dest_ports) else max(possible_dest_ports, key=possible_dest_ports.get)
        return src_and_dest

    def rank_popular_incoming_ports(self):
        incoming_ports_dict = {}
        trace_length = len(self.trace)
        for i in range(trace_length):
            srcport = self.trace[i][self.trace[i].transport_layer].srcport
            if srcport not in incoming_ports_dict:
                incoming_ports_dict[srcport] = 0
            if srcport in incoming_ports_dict:
                incoming_ports_dict[srcport] = int(incoming_ports_dict[srcport]) + 1 
        return incoming_ports_dict
        
    def rank_popular_outgoing_ports(self):
        outgoing_ports_dict = {}
        trace_length = len(self.trace)
        for i in range(trace_length):
            dstport = self.trace[i][self.trace[i].transport_layer].dstport
            if dstport not in outgoing_ports_dict:
                outgoing_ports_dict[dstport] = 0
            if dstport in outgoing_ports_dict:
                outgoing_ports_dict[dstport] = int(outgoing_ports_dict[dstport]) + 1 
        return outgoing_ports_dict

    def get_tls_size_trace(self):
        trace_list_direction = []
        trace_list_size = []
        # trace_list_port = []
        src_and_dest_ports = self.analyze_src_and_dest()
        trace_length = len(self.trace)
        for i in range(trace_length):
            if "TLS" not in str(self.trace[i].layers):
                continue
            tcp_layer = self.trace[i][self.trace[i].transport_layer]
            tls_layers = self.trace[i].get_multiple_layers("TLS")
            for tls_layer in tls_layers:
                # print(tcp_layer.srcport + " " + tcp_layer.dstport)
                if (tcp_layer.srcport in src_and_dest_ports.values() \
                        and tcp_layer.dstport in src_and_dest_ports.values()):
                    if (tls_layer.record.__class__.__name__ == "LayerFieldsContainer"):
                        trace_list_size += [i.size for i in tls_layer.record.all_fields]
                        trace_list_direction += [1 if tcp_layer.srcport == src_and_dest_ports["src"] else -1 for _ in tls_layer.record.all_fields]
                        # trace_list_direction += [1 if tcp_layer.srcport != 853 else -1 for _ in tls_layer.record.all_fields]
                        # trace_list_port += [tcp_layer.dstport for _ in tls_layer.record.all_fields]
                    elif (tls_layer.record.__class__.__name__ == "LayerField"):
                        trace_list_size += [tls_layer.record.size]
                        # trace_list_direction += [1 if tcp_layer.srcport != 853 else -1]
                        trace_list_direction += [1 if tcp_layer.srcport == src_and_dest_ports["src"] else -1]
                        # trace_list_port += [tcp_layer.dstport]
        return trace_list_size, trace_list_direction #, trace_list_port

    def packets_to_stdout(self):
        file = open("test_out.txt", "w")
        trace_length = len(self.trace)
        for i in range(trace_length):
            file.write(str(self.trace[i]).strip())
            print(self.trace[i])
        file.close()

def selenium_browser_get_process(website_and_seconds_of_capture):
	website = website_and_seconds_of_capture[0]
	seconds_of_capture = website_and_seconds_of_capture[1]
	website_url = f"https://{website}"
	browser: webdriver.Chrome = init_browser()
	browser.set_page_load_timeout(seconds_of_capture)
	try:
		browser.get(website_url)
	except:
		browser.close()
		return False
	time.sleep(seconds_of_capture)
	browser.close()
	return True
		
		

def sniff_packets(website, seconds_of_capture=30):
	cap_final = None
	good_website = True
	while True:
		cap = pyshark.LiveCapture(interface='any', display_filter="(ip.addr == 1.1.1.1) && !dns && !mdns && !http")
		try:
			with concurrent.futures.ProcessPoolExecutor() as executor:
				p1 = executor.submit(selenium_browser_get_process, [website, seconds_of_capture])
				cap.sniff(timeout=seconds_of_capture)
				good_website = p1.result()
			os.system("pkill chrome")
			cap_final = cap
			break
		except WebDriverException:
			continue
	return Capture(live_capture=cap_final), good_website

def has_internet(url):
	try:
		return urllib3.PoolManager().request("GET", url).status == 200
	except urllib3.exceptions.MaxRetryError:
		return False

def convert_to_json_format(packet_capture: Capture, website_name):
	try:
		trace = packet_capture.get_tls_size_trace()
		# dict_outgoing_ports = packet_capture.rank_popular_outgoing_ports()
		# list_outgoing_ports = sorted(list(dict_outgoing_ports))
		sizes = trace[0]
		directions = trace[1]
		# ports = trace[2]
		print(sizes)
		trace_dict = {
			"website": website_name,
			# "recieved": [size for idx, size in enumerate(sizes) if directions[idx] == -1],
			# "sent": [size for idx, size in enumerate(sizes) if directions[idx] == 1],
			# "recieved_ports": [list_outgoing_ports.index(port) for idx, port in enumerate(ports) if directions[idx] == -1 ],
			# "sent_ports": [list_outgoing_ports.index(port) for idx, port in enumerate(ports) if directions[idx] == 1 ],
			# "port_usage": [[list_outgoing_ports.index(port_number), dict_outgoing_ports[port_number]] for port_number in list_outgoing_ports],
			# "all_ports": [list_outgoing_ports.index(port) for port in ports],
			"all_sizes": sizes,
			"all_directions": directions
		}
		return trace_dict
	except:
		return None

def write_to_capture_folder(dict_to_write, capture_folder_name, website_name):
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
	data_clean = [packet_capture for packet_capture in data if len(list(packet_capture["all_sizes"])) > 3]
	data_clean.append(dict_to_write)
	json_file = open(filename, "w")
	json.dump(data_clean, json_file)
	json_file.close()

# Filter by port
if __name__ == "__main__":
	os.system("ulimit -n 20480")
	# Create the captures folder and prompt user if it already exists?
	captures_folder_name = "captures_small_cloudflare"
	try:
		os.mkdir(captures_folder_name)
	except (FileExistsError):
		proceed_with_capture = input(f"The '{captures_folder_name}' folder already exists. Do you wish to proceed collecting data (This will append to the existing dataset)? [Y/n]").strip().lower()
		if proceed_with_capture != "y":
			print("Exiting.")
			exit()
			
	# Collect data and place them into the capture folder
	file_websites = open("short_list_300.txt", "r+")
	samples = 10
	bad_packet_count_number = 3		# The number of packets needed to be considered a valid DoT lookup.
	max_connection_attempts = 2		# Connection attempts to a website that is refusing to connect
	max_bad_packet_count_attempts = 20	# Sometimes the capture is 1 or 2 packets long. This shouldn't be possible. Retry attempts.
	seconds_of_capture = 20
	start_website = "fokuspokus.si"		# The website to start collecting  #fuds.si
	start_iteration = 0			# The sample number to start collecting
	start_collecting = False		# Set this to True if you want to start from beginning otherwise False will be a custom start
	failed_to_connect = False
	websites = file_websites.readlines()
	for website_name in websites:
		for sample_number in range(samples):
			website_name = website_name.strip()
			if sample_number == start_iteration and website_name == start_website:
				start_collecting = True
			if not start_collecting:
				continue
			connection_attempts = 0
			bad_packet_count_attempts = 0
			while True:
				try:
					while True:
						if not has_internet("http://www.google.com"):
							print("No internet. Will retry in 30 seconds")
							time.sleep(30)
						else:
							break
					sniff_packets_result = sniff_packets(website_name, seconds_of_capture)
					packet_capture: Capture = sniff_packets_result[0]
					good_website: bool = sniff_packets_result[1]
					
					if packet_capture is None or good_website == False:
						connection_attempts += 1
						print(f"There was an error connecting to {website_name}. Attempt [{str(connection_attempts)}/{str(max_connection_attempts)}]")
						if connection_attempts == max_connection_attempts:
							print(f"Failed to connect to {website_name}. Skipping.")
							failed_to_connect = True
							break
						continue
						
					json_format = convert_to_json_format(packet_capture, website_name)
					if json_format is None:
						print("Error parsing the trace. Retrying...")
						continue
						
					if len(list(json_format["all_sizes"])) <= bad_packet_count_number:
						bad_packet_count_attempts += 1
						print(f"{website_name} returned an invalid number of packets. Reconnecting to see if this was intentional. Attempt [{str(bad_packet_count_attempts)}/{str(max_bad_packet_count_attempts)}]")
						if bad_packet_count_attempts == max_bad_packet_count_attempts:
							print(f"It seems like the irregular packets are intentional. Collecting the data for {website_name}.")
							write_to_capture_folder(json_format, captures_folder_name, website_name)
							break
						else:
							time.sleep(5)
							continue
					else:
						write_to_capture_folder(json_format, captures_folder_name, website_name)
						print(f"Successfully collected trace for {website_name}.")
				except TimeoutException:
					print(f"Timeout Error. {website_name} is down.")
					break	
				except WebDriverException:
					while not has_internet("http://www.google.com"):
						time_to_sleep = 60
						print(f"Network Error. Sleeping for {time_to_sleep} seconds.")
						time.sleep(60)
					print("There was a WebdriverException, but now reattempting connection.")
					continue
				else:
					break
			if failed_to_connect:
				failed_to_connect = False
				break
