from burp import IBurpExtender, IHttpListener, ITab, IContextMenuFactory
from java.io import PrintWriter
from java.util import HashSet, ArrayList
from javax import swing
from java.awt import Font, Toolkit
from java.awt import Dimension
from java.awt.datatransfer import StringSelection
from javax.swing.text import DefaultHighlighter
import java.awt.Color

class BurpExtender(IBurpExtender, IHttpListener, ITab, IContextMenuFactory):
    def registerExtenderCallbacks(self, callbacks):
        self.callbacks = callbacks
        self.helpers = callbacks.getHelpers()
        callbacks.setExtensionName("API Endpoints")

        self.stdout = PrintWriter(callbacks.getStdout(), True)
        self.stderr = PrintWriter(callbacks.getStderr(), True)

        callbacks.issueAlert("API Endpoints enabled")

        self.requests = HashSet()
        self.initUI()
        self.callbacks.addSuiteTab(self)
        self.callbacks.registerHttpListener(self)
        self.callbacks.registerContextMenuFactory(self)

        self.stdout.println("API Endpoints loaded.")

    def initUI(self):
        # Create the main panel and components
        self.tab = swing.JPanel()
        self.outputTxtArea = swing.JTextArea()
        self.outputTxtArea.setFont(Font("Consolas", Font.PLAIN, 15))
        self.outputTxtArea.setLineWrap(True)

        # Control buttons
        clearBtn = swing.JButton("Clear Log", actionPerformed=self.clearLog)
        exportBtn = swing.JButton("Export Log", actionPerformed=self.exportLog)
        processAllBtn = swing.JButton("Process All In-Scope Requests", actionPerformed=self.processAllInScopeRequests)

        # Filter controls - First row
        self.excludeOptionsCheckbox = swing.JCheckBox("Exclude OPTIONS", True)
        self.excludeExtensionsCheckbox = swing.JCheckBox("Exclude Extensions", True)
        self.extensionsField = swing.JTextField("js,css,png,jpg,jpeg,gif,ico,svg,woff,woff2,ttf,pdf", 20)
        # Set fixed height to match buttons and prevent vertical expansion
        self.extensionsField.setPreferredSize(Dimension(250, 25))
        self.extensionsField.setMinimumSize(Dimension(250, 25))
        self.extensionsField.setMaximumSize(Dimension(250, 25))
        extensionsLabel = swing.JLabel("Extensions:")

        # Search bar components (below the control buttons)
        self.searchField = swing.JTextField(10)  # Set 20 columns for a reasonably wide search bar
        # Set the preferred, minimum, and maximum size to reduce the height of the search box
        self.searchField.setPreferredSize(Dimension(300, 20))  # Set a reasonable width (200) and desired height (20)
        self.searchField.setMinimumSize(Dimension(300, 20))    # Ensure it does not shrink below this height
        self.searchField.setMaximumSize(Dimension(300, 20))    # Prevent it from growing taller
        searchBtn = swing.JButton("Search", actionPerformed=self.searchLog)

        # Scroll pane for text area
        logPane = swing.JScrollPane(self.outputTxtArea)

        # Set up the layout
        layout = swing.GroupLayout(self.tab)
        self.tab.setLayout(layout)
        layout.setAutoCreateGaps(True)
        layout.setAutoCreateContainerGaps(True)

        # Define horizontal layout
        layout.setHorizontalGroup(
            layout.createParallelGroup()
            .addGroup(layout.createSequentialGroup()
                .addComponent(clearBtn)
                .addComponent(exportBtn)
                .addComponent(processAllBtn)
                .addComponent(searchBtn)
            )
            .addGroup(layout.createSequentialGroup()
                .addComponent(self.excludeOptionsCheckbox)
                .addComponent(self.excludeExtensionsCheckbox)
                .addComponent(extensionsLabel)
                .addComponent(self.extensionsField)
            )
            .addGroup(layout.createSequentialGroup()
                .addComponent(self.searchField)
            )
            .addComponent(logPane)
        )

        # Define vertical layout
        layout.setVerticalGroup(
            layout.createSequentialGroup()
            .addGroup(layout.createParallelGroup()
                .addComponent(clearBtn)
                .addComponent(exportBtn)
                .addComponent(processAllBtn)
                .addComponent(searchBtn)
            )
            .addGroup(layout.createParallelGroup()
                .addComponent(self.excludeOptionsCheckbox)
                .addComponent(self.excludeExtensionsCheckbox)
                .addComponent(extensionsLabel)
                .addComponent(self.extensionsField)
            )
            .addGroup(layout.createParallelGroup()
                .addComponent(self.searchField)
            )
            .addComponent(logPane)
        )

    def getTabCaption(self):
        return "API Endpoints"

    def getUiComponent(self):
        return self.tab

    def clearLog(self, event):
        self.outputTxtArea.setText("")
        self.requests.clear()

    def exportLog(self, event):
        chooseFile = swing.JFileChooser()
        if chooseFile.showDialog(self.tab, "Choose file") == swing.JFileChooser.APPROVE_OPTION:
            try:
                filename = chooseFile.getSelectedFile().getCanonicalPath()
                with open(filename, 'w') as file:
                    file.write(self.outputTxtArea.getText())
                self.stdout.println("Log exported to: " + filename)
            except Exception as e:
                self.stderr.println("Error exporting log: " + str(e))

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        try:
            if messageIsRequest:
                self.processRequest(messageInfo)
        except Exception as e:
            self.stderr.println("Error processing HTTP message: " + str(e))

    def processRequest(self, messageInfo):
        requestInfo = self.helpers.analyzeRequest(messageInfo)
        url = requestInfo.getUrl()
        if self.callbacks.isInScope(url):
            headers = requestInfo.getHeaders()
            if headers:
                firstLine = headers[0]
                method = firstLine.split(" ")[0]
                
                # Check if we should exclude OPTIONS requests
                if self.excludeOptionsCheckbox.isSelected() and method.upper() == "OPTIONS":
                    return
                
                # Check if we should exclude based on file extensions
                if self.excludeExtensionsCheckbox.isSelected():
                    if self.shouldExcludeByExtension(url.getPath()):
                        return
                
                full_path = "{} {}{}".format(method, url.getHost(), url.getPath())
                if full_path not in self.requests:
                    self.requests.add(full_path)
                    self.outputTxtArea.append(full_path + "\n")

    def shouldExcludeByExtension(self, path):
        """Check if the path should be excluded based on file extension"""
        try:
            # Get the extensions from the text field
            extensions_text = self.extensionsField.getText().strip()
            if not extensions_text:
                return False
            
            # Split by comma and clean up each extension
            excluded_extensions = [ext.strip().lower() for ext in extensions_text.split(",")]
            
            # Extract file extension from path
            if "." in path:
                # Get the last part after the last dot
                file_extension = path.split(".")[-1].lower()
                
                # Check if this extension should be excluded
                return file_extension in excluded_extensions
            
            return False
        except Exception as e:
            self.stderr.println("Error checking extension filter: " + str(e))
            return False

    def processAllInScopeRequests(self, event):
        try:
            inScopeItems = self.callbacks.getProxyHistory()
            for item in inScopeItems:
                if self.callbacks.isInScope(self.helpers.analyzeRequest(item).getUrl()):
                    self.processRequest(item)
        except Exception as e:
            self.stderr.println("Error processing all in-scope requests: " + str(e))

    def searchLog(self, event):
        # Clear previous highlights
        self.outputTxtArea.getHighlighter().removeAllHighlights()

        # Get the text to search for
        searchText = self.searchField.getText()
        if not searchText:
            return

        # Search in the text area
        content = self.outputTxtArea.getText()
        startIndex = 0

        while startIndex < len(content):
            # Find the next occurrence
            index = content.find(searchText, startIndex)
        
            # Break if no more occurrences are found
            if index == -1:
                break

            # Highlight the found text
            try:
                highlighter = self.outputTxtArea.getHighlighter()
                painter = DefaultHighlighter.DefaultHighlightPainter(java.awt.Color.YELLOW)
                highlighter.addHighlight(index, index + len(searchText), painter)
            except Exception as e:
                self.stderr.println("Error highlighting text: " + str(e))

            # Move the starting point to search for the next occurrence
            startIndex = index + len(searchText)
    
        # Request focus to ensure highlights are visible
        self.outputTxtArea.requestFocus()

    # Context Menu Factory Implementation
    def createMenuItems(self, invocation):
        # Show the menu item in Repeater and Proxy tabs
        if invocation.getInvocationContext() == invocation.CONTEXT_MESSAGE_EDITOR_REQUEST or \
           invocation.getInvocationContext() == invocation.CONTEXT_MESSAGE_VIEWER_REQUEST or \
           invocation.getInvocationContext() == invocation.CONTEXT_PROXY_HISTORY:
            
            # Get the tool flag to check if we're in Repeater or Proxy
            toolFlag = invocation.getToolFlag()
            if toolFlag == self.callbacks.TOOL_REPEATER or toolFlag == self.callbacks.TOOL_PROXY:
                menuItems = ArrayList()
                
                # Create menu item
                menuItem = swing.JMenuItem("Copy API Endpoint Format")
                menuItem.addActionListener(lambda x: self.copyEndpointFormat(invocation))
                menuItems.add(menuItem)
                
                return menuItems
        
        return None

    def copyEndpointFormat(self, invocation):
        try:
            # Get the HTTP request from the invocation
            httpRequestResponse = invocation.getSelectedMessages()[0]
            
            # Analyze the request
            requestInfo = self.helpers.analyzeRequest(httpRequestResponse)
            url = requestInfo.getUrl()
            headers = requestInfo.getHeaders()
            
            if headers:
                # Extract method from the first line of headers
                firstLine = headers[0]
                method = firstLine.split(" ")[0]
                
                # Format the endpoint in your custom format
                formatted_endpoint = "{} {}{}".format(method, url.getHost(), url.getPath())
                
                # Copy to clipboard
                self.copyToClipboard(formatted_endpoint)
                
                # Log the action
                self.stdout.println("Copied to clipboard: " + formatted_endpoint)
                
                # Apply the same filtering logic when adding to main log
                should_add_to_log = True
                
                # Check OPTIONS filter
                if self.excludeOptionsCheckbox.isSelected() and method.upper() == "OPTIONS":
                    should_add_to_log = False
                
                # Check extension filter
                if should_add_to_log and self.excludeExtensionsCheckbox.isSelected():
                    if self.shouldExcludeByExtension(url.getPath()):
                        should_add_to_log = False
                
                # Add to main log if not filtered and not already present
                if should_add_to_log and formatted_endpoint not in self.requests:
                    self.requests.add(formatted_endpoint)
                    self.outputTxtArea.append(formatted_endpoint + "\n")
                
        except Exception as e:
            self.stderr.println("Error copying endpoint format: " + str(e))

    def copyToClipboard(self, text):
        try:
            # Get system clipboard
            clipboard = Toolkit.getDefaultToolkit().getSystemClipboard()
            
            # Create a StringSelection object with the text
            stringSelection = StringSelection(text)
            
            # Set the clipboard contents
            clipboard.setContents(stringSelection, None)
            
        except Exception as e:
            self.stderr.println("Error copying to clipboard: " + str(e))