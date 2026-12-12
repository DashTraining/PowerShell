#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '1.03 ForEach-Object LAB.psm1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G


# This is a lab for ForEach-Object usage.


# INTRODUCTION

# 1. Run this line to save a value to a variable.
$ComputerName = 'localhost'

# 2. Use Get-Member to inspect the System.String object that is now in the variable.
#    Notice the Chars parametrized property.
#    The index argument allows you to pick a letter from the string at that index. Indexing starts at 0.

# 3. Use the Chars parametrized property to pick a single letter of the string in $ComputerName.
#    For example, this will show the third letter of the string:
$ComputerName.Chars(2)


# SCENARIO

# You need to organize your installation packages into vendor folders.
# The vendor folders themselves need to be organized into folders,
# which will be named by the first letter of vendor name. For example:

#  + Packages
#    + A
#      + Adobe
#        - Acrobat_Reader_12.3.msi

# Your job is to create the folder structure.


# TASKS

# 1. Navigate to a directory location for the exercise, like your TEMP folder

# 2. Create a directory for vendors and enter that directory
New-Item -ItemType Directory -Name Packages | Set-Location

# 3. Run this line to save the list of software vendors to a variable. Add more if you feel like it.
$Vendors = 'Adobe','Microsoft','Google','Autodesk'

# 4. Using ForEach-Object, pick the first letter of each string in $Vendors.

# 5. Read help on Select-Object on how it can select unique objects.
#    Use it to create a unique list of the first letters.

# 6. Using ForEach-Object, create subdirectories named using the unique first letters of vendors.
#    You will need to use the New-Item cmdlet... a line to get you started is below:






#################################################################################
# ANSWER
#
# #####
#
# ####
#
# ###
#
# ##
#
# #
#
$Vendors |
 ForEach-Object {$_.Chars(0)} |
 Select-Object -Unique |
 ForEach-Object {New-Item -ItemType Directory -Name $_}
