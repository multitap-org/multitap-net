// The rules for virtual paths (net_content_path.h): what a safe part is, how a
// path splits into parts and what a shared folder is called. The messages
// that carry paths are in net_content.cpp.

#include "net_content_path.h"

#include <algorithm>
#include <cstdint>
#include <cstring>

#include "host_log.h"

#if defined(_WIN32)
// A Windows device name, with or without an extension and in any case
// ("nul", "COM1.txt", "lpt9 .x"): opening it opens the device, not a file.
static bool is_device_name(const std::string* part)
{
    size_t stem_end = part->find('.');
    std::string stem = part->substr(0, stem_end);
    while (!stem.empty() && stem.back() == ' ')
    {
        stem.pop_back();   // Win32 drops the spaces before the dot too
    }
    for (size_t i = 0; i < stem.size(); i++)
    {
        char c = stem[i];
        stem[i] = c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c;
    }
    if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL")
    {
        return true;
    }
    return stem.size() == 4 && (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0) && stem[3] >= '1' &&
           stem[3] <= '9';
}

#endif

bool net_content_part_is_safe(const std::string* part)
{
    if (part->empty() || *part == "." || *part == "..")
    {
        return false;
    }
#if defined(_WIN32)
    // Windows strips a trailing '.' or ' ' when it opens a file, so
    // "net_identity.cfg." is "net_identity.cfg" there: a name a deny-list
    // would miss. And a device name opens the device. Only on Windows:
    // elsewhere "Mario Bros." is an ordinary file, listed and served like any
    // other; a Windows device that lists it drops it here, since its disk can't
    // hold it.
    if (part->back() == '.' || part->back() == ' ' || is_device_name(part))
    {
        return false;
    }
#endif
    for (size_t i = 0; i < part->size(); i++)
    {
        uint8_t c = static_cast<uint8_t>((*part)[i]);
        if (c < 0x20 || c == 0x7F || c == '\\' || c == ':' || c == '/')
        {
            return false;
        }
    }
    return true;
}

void net_content_split_path(const char* path, std::vector<std::string>* parts)
{
    parts->clear();
    std::string part;
    for (const char* cursor = path; *cursor != '\0'; cursor++)
    {
        if (*cursor == '/')
        {
            parts->push_back(part);
            part.clear();
        }
        else
        {
            part.push_back(*cursor);
        }
    }
    parts->push_back(part);
}

bool net_content_split_checked(const char* path, std::vector<std::string>* parts)
{
    if (std::strlen(path) > NET_CONTENT_PATH_MAX)
    {
        host_log(LogLevel::warning, "Network: refused a path longer than %zu bytes", NET_CONTENT_PATH_MAX);
        return false;
    }
    net_content_split_path(path, parts);
    for (size_t i = 0; i < parts->size(); i++)
    {
        if (!net_content_part_is_safe(&(*parts)[i]))
        {
            host_log(LogLevel::warning, "Network: refused path \"%s\"", path);
            return false;
        }
    }
    return true;
}

// The folder's own name: "/home/ana/roms/" -> "roms"; a root ("/", "C:/")
// has none, so it's shown whole.
std::string net_content_folder_name(const std::string* path)
{
    size_t end = path->size();
    while (end > 0 && (*path)[end - 1] == '/')
    {
        end--;
    }
    size_t begin = end;
    while (begin > 0 && (*path)[begin - 1] != '/')
    {
        begin--;
    }
    std::string name = path->substr(begin, end - begin);
    if (name.empty() || name.find(':') != std::string::npos)
    {
        name = *path;   // "/" or "C:": not a name a path could hold; replaced below
        for (size_t i = 0; i < name.size(); i++)
        {
            if (name[i] == '/' || name[i] == ':')
            {
                name[i] = '_';
            }
        }
        if (name.empty())
        {
            name = "_";
        }
    }
    return name;
}

std::string net_content_unique_name(const std::vector<std::string>* taken, const std::string* base)
{
    std::string name = *base;
    for (uint32_t n = 2; std::find(taken->begin(), taken->end(), name) != taken->end(); n++)
    {
        name = *base + " " + std::to_string(n);
    }
    return name;
}

static char lower_ascii(char c)
{
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

bool net_content_name_before(const std::string* a, const std::string* b)
{
    size_t length = a->size() < b->size() ? a->size() : b->size();
    for (size_t i = 0; i < length; i++)
    {
        char x = lower_ascii((*a)[i]);
        char y = lower_ascii((*b)[i]);
        if (x != y)
        {
            return static_cast<uint8_t>(x) < static_cast<uint8_t>(y);
        }
    }
    if (a->size() != b->size())
    {
        return a->size() < b->size();
    }
    return *a < *b;
}
