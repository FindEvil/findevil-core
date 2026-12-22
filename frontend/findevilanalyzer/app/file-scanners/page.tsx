'use client';

import React, { useState, useEffect } from 'react';
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { FileCode } from "lucide-react";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useToast } from "@/hooks/use-toast";
import yaml from 'js-yaml';
import { apiFetch } from '@/lib/api-client';
import OcsfFieldCatalogPanel from '@/components/OcsfFieldCatalogPanel';

interface YamlConfig {
  [key: string]: unknown;
}

const FileScannerPage = () => {
  const [yamlConfigs, setYamlConfigs] = useState<YamlConfig>({});
  const [selectedConfig, setSelectedConfig] = useState<string>('');
  const [editedContent, setEditedContent] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const { toast } = useToast();

  useEffect(() => {
    fetchYamlConfigs();
  }, []);

  useEffect(() => {
    if (selectedConfig && yamlConfigs[selectedConfig]) {
      try {
        const yamlString = yaml.dump(yamlConfigs[selectedConfig]);
        setEditedContent(yamlString);
      } catch (error) {
        console.error('Error converting YAML to string:', error);
        setEditedContent('Error loading YAML content');
      }
    }
  }, [selectedConfig, yamlConfigs]);

  const fetchYamlConfigs = async () => {
    try {
      const response = await apiFetch('/api/file-scanners/yaml_configs/');
      const data = await response.json();
      setYamlConfigs(data);
      setLoading(false);
    } catch (error) {
      console.error('Error fetching YAML configs:', error);
      setLoading(false);
    }
  };

  const handleSave = async () => {
    try {
      yaml.load(editedContent);

      const response = await apiFetch('/api/file-scanners/update_yaml/', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          filename: selectedConfig,
          content: editedContent,
        }),
      });

      if (response.ok) {
        toast({
          title: "Success",
          description: "YAML configuration updated successfully",
        });
        fetchYamlConfigs();
      } else {
        throw new Error('Failed to update YAML');
      }
    } catch (error) {
      toast({
        variant: "destructive",
        title: "Error",
        description: error instanceof Error ? error.message : "Failed to update YAML configuration",
      });
    }
  };

  return (
    <div className="w-full space-y-6 py-6">
      <h1 className="text-2xl font-semibold tracking-tight text-foreground">
        Parser Configurations
      </h1>

      <Tabs defaultValue="scanner-yaml" className="w-full">
          <TabsList className="grid w-full max-w-md grid-cols-2 mb-6">
            <TabsTrigger value="scanner-yaml">Scanner YAML</TabsTrigger>
            <TabsTrigger value="ocsf-fields">OCSF fields</TabsTrigger>
          </TabsList>

          <TabsContent value="scanner-yaml">
            {loading ? (
              <p className="text-muted-foreground">Loading configurations…</p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className="space-y-2">
                  {Object.keys(yamlConfigs).map((filename) => (
                    <Card
                      key={filename}
                      className={`hover:shadow-md transition-shadow cursor-pointer ${
                        selectedConfig === filename ? 'border-primary' : ''
                      }`}
                      onClick={() => setSelectedConfig(filename)}
                    >
                      <CardContent className="p-4 flex items-center gap-3">
                        <FileCode className="h-5 w-5 text-blue-500" />
                        <span>{filename.replace('.yaml', '')}</span>
                      </CardContent>
                    </Card>
                  ))}
                </div>

                <div className="md:col-span-2">
                  {selectedConfig ? (
                    <Card>
                      <CardHeader className="flex flex-row items-center justify-between">
                        <CardTitle>
                          <div className="flex items-center gap-2">
                            <FileCode className="h-5 w-5 text-blue-500" />
                            {selectedConfig}
                          </div>
                        </CardTitle>
                        <Button
                          onClick={handleSave}
                          className="ml-auto"
                        >
                          Save Changes
                        </Button>
                      </CardHeader>
                      <CardContent>
                        <Textarea
                          value={editedContent}
                          onChange={(e) => setEditedContent(e.target.value)}
                          className="font-mono text-sm min-h-[500px]"
                          placeholder="Edit YAML configuration..."
                        />
                      </CardContent>
                    </Card>
                  ) : (
                    <div className="text-center text-muted-foreground mt-8">
                      Select a parser configuration to edit
                    </div>
                  )}
                </div>
              </div>
            )}
          </TabsContent>

        <TabsContent value="ocsf-fields">
          <OcsfFieldCatalogPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
};

export default FileScannerPage;
