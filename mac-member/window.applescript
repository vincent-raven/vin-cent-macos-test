on run
    showMemberWindow()
end run

on open location incomingURL
    if incomingURL is "vin-cent://open" or incomingURL is "vin-cent://open/" then
        activate
        showMemberWindow()
    end if
end open location

on showMemberWindow()
    activate
    set ctl to quoted form of (POSIX path of (path to resource "node-control"))
    set pair to quoted form of (POSIX path of (path to resource "pair-client"))
    repeat
        try
            set runtime to do shell script (ctl & " status")
            if runtime is "Needs attention" then
                set picked to button returned of (display dialog "Your node is set up but is not answering." with title "VIN-CENT Member Node" buttons {"Close", "Stop node", "Start node"} default button "Close")
            else
                try
                    set saved to do shell script (pair & " cached")
                on error
                    set saved to "unknown"
                end try
                if saved starts with "linked " then
                    set linkText to "Last confirmed link: meCo account " & (text 8 thru -1 of saved) & "."
                    set linkButton to "Check link"
                else if saved is "unknown" then
                    set linkText to "Saved link information is unavailable."
                    set linkButton to "Check link"
                else
                    set linkText to "Link this Mac to your meCo account once."
                    set linkButton to "Link to meCo"
                end if
                if runtime is "Running" then
                    set nodeText to "Your node is running. Start at sign-in is on."
                    set nodeButton to "Stop node"
                else
                    set nodeText to "Your node is stopped. Start at sign-in is off."
                    set nodeButton to "Start node"
                end if
                set picked to button returned of (display dialog (nodeText & return & return & linkText) with title "VIN-CENT Member Node" buttons {nodeButton, linkButton, "Close"} default button "Close")
            end if
            if picked is "Close" then exit repeat
            if picked is "Start node" then
                do shell script (ctl & " start")
            else if picked is "Stop node" then
                do shell script (ctl & " stop")
            else
                if picked is "Link to meCo" then
                    set linkReply to do shell script (pair & " request")
                    if linkReply starts with "code " then
                        set pairCode to text 6 thru -1 of linkReply
                        set followUpButton to button returned of (display dialog ("Your code is " & pairCode & return & return & "Copy it and open meCo. Sign in, paste the code, then choose Link this computer.") with title "Link this Mac" buttons {"Later", "Copy & open meCo"} default button "Copy & open meCo")
                        if followUpButton is "Copy & open meCo" then
                            set the clipboard to pairCode
                            open location "https://dyov.io/vin-node-link.php"
                            display dialog "After you approve this Mac in meCo, check the link here." with title "Link this Mac" buttons {"Later", "Check link"} cancel button "Later" default button "Check link"
                            set linkReply to do shell script (pair & " status")
                        end if
                    end if
                else
                    set linkReply to do shell script (pair & " status")
                end if
                if linkReply starts with "linked " then
                    display dialog ("Linked to meCo account " & (text 8 thru -1 of linkReply) & ".") with title "Link this Mac" buttons {"OK"} default button "OK"
                else if linkReply is "unlinked" then
                    display dialog "This Mac is awaiting approval. If the code expired, choose Link to meCo again." with title "Link this Mac" buttons {"OK"} default button "OK"
                end if
            end if
        on error msg number n
            if n is -128 then exit repeat
            display alert "VIN-CENT Member Node" message msg as warning
        end try
    end repeat
end showMemberWindow
